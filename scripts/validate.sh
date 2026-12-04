#!/bin/bash
# validate.sh checks a pqready JSON scan against OpenSSL, LibreSSL and OpenSSH
# and prints one Markdown table per endpoint. See docs/VALIDATION.md.
#
#   scripts/validate.sh scan.json > results.md
#
# OPENSSL must be OpenSSL 3.5 or later, for the ML-KEM groups. LEGACY must still
# have 3DES and RC4 suites; macOS's /usr/bin/openssl (LibreSSL 3.3) does. Neither
# has EXPORT suites, so TESTSSL, if set to a testssl.sh checkout, answers for those.
set -u
OPENSSL=${OPENSSL:-openssl}
LEGACY=${LEGACY:-/usr/bin/openssl}
TESTSSL=${TESTSSL:-}
json=$1
agree=0 noanswer=0 disagree=0 noref=0

# hs runs one handshake and prints yes, no (the server sent an alert or answered
# with a version or suite that was not offered) or "no answer" (EOF, reset or
# timeout). The rest of its output stays in $out.
hs() {
	local bin=$1
	shift
	sleep 0.25 # under 5 new connections a second, like pqready -rate 5
	out=$(timeout 15 "$bin" s_client "${conn[@]}" "$@" </dev/null 2>&1)
	local rc=$?
	if grep -q 'Cipher is ' <<<"$out" && ! grep -q 'Cipher is (NONE)' <<<"$out"; then
		echo yes
	elif grep -qiE 'alert|wrong version number|unsupported protocol|wrong cipher' <<<"$out"; then
		echo no
	elif grep -qiE 'unexpected eof|errno|reset|timed out' <<<"$out" || [ $rc = 124 ]; then
		echo "no answer"
	else
		echo "error: $(grep -m1 -i error <<<"$out")"
	fi
}

row() { # check pqready reference
	local v=disagree
	if [ "$2" = "$3" ]; then
		v=agree agree=$((agree + 1))
	elif [ "$2" = unknown ] && [ "$3" = "no answer" ]; then
		v="both: no answer" noanswer=$((noanswer + 1))
	elif [[ $3 == n/a* ]]; then
		v="no reference" noref=$((noref + 1))
	else
		disagree=$((disagree + 1))
	fi
	echo "| $1 | $2 | $3 | $v |"
}

# pq prints yes, no or unknown for a pqready probe: probe is the name pqready
# gives it in Unknown, has a jq test for a yes.
pq() {
	if jq -e --arg p "$1 probe:" ".Results[$i] | (.Unknown // []) | any(startswith(\$p))" "$json" >/dev/null; then
		echo unknown
	elif jq -e ".Results[$i] | $2" "$json" >/dev/null; then
		echo yes
	else
		echo no
	fi
}

# group names OpenSSL's negotiated group the way Go does.
group() {
	local g
	g=$(sed -nE 's/^Negotiated TLS1.3 group: (.*)/\1/p; s/^Peer Temp Key: ([^,]*, )?([^,]*),.*/\2/p' <<<"$out" | head -1)
	case $g in
	prime256v1 | secp256r1) echo CurveP256 ;;
	secp384r1) echo CurveP384 ;;
	secp521r1) echo CurveP521 ;;
	*) echo "${g:-none}" ;;
	esac
}

# leafkey names the leaf certificate's key the way pqready does.
leafkey() {
	sed -nE '/^ 0 s:/,/a:PKEY/s/.*a:PKEY: (.*); sigalg.*/\1/p' <<<"$out" | sed -E '
		s/^RSA, ([0-9]+) \(bit\)/RSA-\1/; s/^EC, \((prime256v1|secp256r1)\)/ECDSA-P-256/
		s/^EC, \(secp384r1\)/ECDSA-P-384/; s/^EC, \(secp521r1\)/ECDSA-P-521/; s/^ED25519.*/Ed25519/'
}

has() { "$1" ciphers "$2" >/dev/null 2>&1; }

# exportsuites asks testssl.sh, which writes its own ClientHellos, whether the
# server takes EXPORT suites.
exportsuites() {
	local d f
	d=$(mktemp -d)
	(cd "${TESTSSL%/*}" && ./testssl.sh --quiet --warnings off --openssl "$OPENSSL" --ip "${ip//[\[\]]/}" \
		-s ${st:+-t "$st"} --jsonfile "$d/ts.json" "$host:$port") >/dev/null 2>&1
	f=$(jq -r '.[] | select(.id == "cipherlist_EXPORT") | .finding' "$d/ts.json" 2>/dev/null)
	case $f in
	"not offered") echo no ;;
	offered) echo yes ;;
	*) echo "error: testssl.sh said ${f:-nothing}" ;;
	esac
}

echo "References: $("$OPENSSL" version | cut -d' ' -f1-2), $("$LEGACY" version), $(ssh -V 2>&1 | cut -d, -f1)${TESTSSL:+, testssl.sh $(sed -n 's/^declare -r VERSION="\(.*\)"/\1/p' "$TESTSSL")}"
for i in $(seq 0 $(($(jq '.Results | length' "$json") - 1))); do
	r() { jq -r ".Results[$i].$1 // empty" "$json"; }
	host=$(r Addr) ip=$(r IP) proto=$(r Protocol) st=$(r StartTLS)
	port=${host##*:} host=${host%:*}
	[[ $ip == *:* ]] && ip="[$ip]"
	echo
	echo "### $host:$port${st:+ ($st STARTTLS)}, $ip"
	echo
	if [ -n "$(r Err)" ]; then
		echo "pqready could not scan it: $(r Err)"
		continue
	fi
	echo "| Check | pqready | Reference | Result |"
	echo "|---|---|---|---|"

	if [ "$proto" = ssh ]; then
		sleep 0.25
		out=$(ssh -F /dev/null -vvv -p "$port" -o BatchMode=yes -o ConnectTimeout=10 \
			-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
			-o PubkeyAuthentication=no -o GSSAPIAuthentication=no "git@${ip//[\[\]]/}" exit 2>&1 | tr -d "\r" |
			sed -n '/peer server KEXINIT proposal/,/ciphers ctos/p')
		for f in "Kex|KEX algorithms" "HostKeys|host key algorithms" "Ciphers|ciphers ctos"; do
			ref=$(sed -n "s/^debug2: ${f#*|}: //p" <<<"$out" | tr , '\n' | grep -vE '^(ext-info-|kex-strict-)' | paste -sd, -)
			row "${f#*|}" "$(jq -r ".Results[$i].${f%|*} | join(\",\")" "$json")" "$ref"
		done
		continue
	fi

	conn=(-connect "$ip:$port" -servername "$host")
	[ -n "$st" ] && conn+=(-starttls "$st")
	hs "$OPENSSL" >/dev/null
	v=$(sed -nE 's/^Protocol: TLSv1$/TLS 1.0/p; s/^Protocol: TLSv(.*)/TLS \1/p' <<<"$out" | head -1)
	row "version, default client" "$(r Version)" "$v"
	row "group, default client" "$(r Group)" "$(group)"
	row "leaf certificate key" "$(jq -r ".Results[$i].Certs[0].Key" "$json")" "$(leafkey)"
	for g in X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024 MLKEM1024; do
		row "$g alone" "$(pq "$g" "(.PQGroups // []) | index(\"$g\")")" "$(hs "$OPENSSL" -tls1_3 -groups "$g")"
	done
	for v in "1.0|-tls1" "1.1|-tls1_1" "1.2|-tls1_2"; do
		row "TLS ${v%|*}" "$(pq "TLS ${v%|*}" "(.Versions // []) | index(\"TLS ${v%|*}\")")" \
			"$(hs "$OPENSSL" "${v#*|}" -cipher DEFAULT@SECLEVEL=0)"
	done
	row "RSA key transport" "$(pq "RSA key transport" .RSAKeyTransport)" "$(hs "$OPENSSL" -no_tls1_3 -cipher kRSA@SECLEVEL=0)"
	for c in "3DES|$LEGACY|3DES" "RC4|$LEGACY|RC4" "NULL|$OPENSSL|eNULL@SECLEVEL=0" \
		"EXPORT|$OPENSSL|EXP@SECLEVEL=0" "anonymous|$OPENSSL|aNULL@SECLEVEL=0"; do
		IFS='|' read -r name bin list <<<"$c"
		ref="n/a: $("$bin" version | cut -d' ' -f1-2) has no $name suites"
		has "$bin" "$list" && ref=$(hs "$bin" -no_tls1_3 -cipher "$list")
		[[ $ref == n/a* && $name == EXPORT && -n $TESTSSL ]] && ref=$(exportsuites)
		row "$name" "$(pq "$name" "(.WeakCiphers // []) | any(startswith(\"$name:\"))")" "$ref"
	done
done
echo
echo "Totals: $agree agree, $noanswer both no answer, $disagree disagree, $noref without a reference."
