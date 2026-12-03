package main

import (
	"cmp"
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"slices"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
)

// pqOffered lists the post-quantum key exchanges an endpoint accepts.
func pqOffered(r *Result) []string {
	if r.Protocol == "tls" {
		return r.PQGroups
	}
	var pq []string
	for _, k := range r.Kex {
		if isPQ(k) {
			pq = append(pq, k)
		}
	}
	return pq
}

type summary struct{ Endpoints, Scanned, Ready, Pinned, High int }

func summarise(results []*Result) summary {
	s := summary{Endpoints: len(results)}
	for _, r := range results {
		if r.Err != "" {
			continue
		}
		s.Scanned++
		ready, pinned := true, false
		for _, f := range r.Findings {
			if f.ID == "kex-not-pq" || f.ID == "kex-below-policy" {
				ready = false
			}
			pinned = pinned || f.ID == "kex-pinned-classical"
			if f.Severity == high {
				s.High++
			}
		}
		if ready {
			s.Ready++
		}
		if pinned {
			s.Pinned++
		}
	}
	return s
}

// isLocal reports whether the results come from pqready local.
func isLocal(results []*Result) bool {
	return !slices.ContainsFunc(results, func(r *Result) bool { return r.Protocol != "file" })
}

// contents says what a file holds: "trust store", "1 certificate", "2 settings".
func contents(r *Result) []string {
	var out []string
	if isTrustStore(r) {
		out = append(out, "trust store")
	}
	for _, c := range []struct {
		n    int
		noun string
	}{{len(r.Certs), "certificate"}, {len(r.Keys), "key"}, {len(r.Settings), "setting"}} {
		if c.n == 1 {
			out = append(out, "1 "+c.noun)
		} else if c.n > 1 {
			out = append(out, fmt.Sprintf("%d %ss", c.n, c.noun))
		}
	}
	return out
}

func printText(w io.Writer, results []*Result, p Policy, at time.Time) {
	fmt.Fprintf(w, "Policy %s · %s\n\n", p.Name, at.Format("2006-01-02 15:04 MST"))
	for _, r := range results {
		addr := r.Addr
		if r.StartTLS != "" {
			addr += " (" + r.StartTLS + " STARTTLS)"
		}
		if r.Err != "" {
			fmt.Fprintf(w, "%s  ERROR %s\n\n", addr, r.Err)
			continue
		}
		switch r.Protocol {
		case "file":
			fmt.Fprintf(w, "%s  %s\n", r.Addr, strings.Join(append([]string{"FILE"}, contents(r)...), " · "))
		case "tls":
			fmt.Fprintf(w, "%s  %s · %s · %s\n", addr, r.Version, kexName(r), r.Cipher)
		default:
			fmt.Fprintf(w, "%s  SSH · %s\n", addr, r.Banner)
		}
		if r.Protocol != "file" {
			fmt.Fprintf(w, "  post-quantum key exchange: %s\n", cmp.Or(strings.Join(pqOffered(r), ", "), "none"))
		}
		for _, f := range r.Findings {
			fmt.Fprintf(w, "  %-8s %s  %s\n", f.Severity, f.ID, f.Detail)
		}
		fmt.Fprintln(w)
	}
	printFixes(w, results)
	s := summarise(results)
	if isLocal(results) {
		fmt.Fprintf(w, "%d files with cryptography · %d pin classical key exchange · %d high findings\n", s.Endpoints, s.Pinned, s.High)
		return
	}
	fmt.Fprintf(w, "%d endpoints · %d scanned · %d meet the %s key-exchange policy · %d high findings\n", s.Endpoints, s.Scanned, s.Ready, p.Name, s.High)
}

// printFixes prints the remediation for each kind of finding once.
func printFixes(w io.Writer, results []*Result) {
	seen := map[string]bool{}
	for _, r := range results {
		for _, f := range r.Findings {
			line := fix(r, f.ID)
			if line == "" || seen[line] {
				continue
			}
			if len(seen) == 0 {
				fmt.Fprintln(w, "How to fix")
			}
			seen[line] = true
			label := f.ID
			if fixes[f.ID+"/"+r.Protocol] != "" {
				label += " (" + strings.ToUpper(r.Protocol) + ")"
			}
			fmt.Fprintf(w, "  %s  %s\n", label, line)
		}
	}
	if len(seen) > 0 {
		fmt.Fprintln(w)
	}
}

//go:embed report.html
var reportHTML string

var reportTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"join":       strings.Join,
	"lower":      strings.ToLower,
	"pq":         pqOffered,
	"kex":        kexName,
	"fix":        fix,
	"contents":   contents,
	"truststore": isTrustStore,
	"date":       func(t time.Time) string { return t.Format("2006-01-02") },
}).Parse(reportHTML))

func writeHTML(w io.Writer, results []*Result, p Policy, at time.Time) error {
	return reportTmpl.Execute(w, map[string]any{
		"Version": version, "Policy": p, "At": at.Format("2 Jan 2006, 15:04 MST"),
		"Results": results, "Summary": summarise(results), "Local": isLocal(results),
	})
}

// Scan is the -json output and the input to pqready diff.
type Scan struct {
	Version, Policy string
	At              time.Time
	Results         []*Result
}

func writeJSON(w io.Writer, results []*Result, p Policy, at time.Time) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(Scan{Version: version, Policy: p.Name, At: at, Results: results})
}

// writeCBOM records what was observed as a CycloneDX 1.6 cryptography bill of materials.
func writeCBOM(w io.Writer, results []*Result, p Policy, at time.Time) error {
	bom := cdx.NewBOM()
	// Set 1.6 directly: EncodeVersion's converter (cyclonedx-go v0.12.0) rewrites
	// cryptographic-asset components as "application" and drops zero quantum levels.
	// Only 1.6 fields are used below.
	bom.SpecVersion, bom.JSONSchema = cdx.SpecVersion1_6, "http://cyclonedx.org/schema/bom-1.6.schema.json"
	bom.SerialNumber = newUUID()
	bom.Metadata = &cdx.Metadata{
		Timestamp:  at.Format(time.RFC3339),
		Tools:      &cdx.ToolsChoice{Components: &[]cdx.Component{{Type: cdx.ComponentTypeApplication, Name: "pqready", Version: version}}},
		Properties: &[]cdx.Property{{Name: "pqready:policy", Value: p.Name}},
	}

	var comps []cdx.Component
	index := map[string]int{}
	asset := func(ref, name string, cp cdx.CryptoProperties, props []cdx.Property) cdx.BOMReference {
		if _, ok := index[ref]; !ok {
			index[ref] = len(comps)
			c := cdx.Component{BOMRef: ref, Type: cdx.ComponentTypeCryptographicAsset, Name: name, CryptoProperties: &cp}
			if len(props) > 0 {
				c.Properties = &props
			}
			comps = append(comps, c)
		}
		return cdx.BOMReference(ref)
	}
	// foundIn records the file a certificate or key was read from.
	foundIn := func(ref cdx.BOMReference, path string) {
		c := &comps[index[string(ref)]]
		if c.Evidence == nil {
			c.Evidence = &cdx.Evidence{Occurrences: &[]cdx.EvidenceOccurrence{}}
		}
		*c.Evidence.Occurrences = append(*c.Evidence.Occurrences, cdx.EvidenceOccurrence{Location: path})
	}
	size := func(bits int) *int {
		if bits == 0 {
			return nil
		}
		return &bits
	}
	algo := func(name string, prim cdx.CryptoPrimitive, level *int) cdx.BOMReference {
		return asset("crypto/algorithm/"+name, name, cdx.CryptoProperties{
			AssetType:           cdx.CryptoAssetTypeAlgorithm,
			AlgorithmProperties: &cdx.CryptoAlgorithmProperties{Primitive: prim, NistQuantumSecurityLevel: level},
		}, nil)
	}
	kex := func(name string) cdx.BOMReference {
		prim := cdx.CryptoPrimitiveKeyAgree
		if isPQ(name) {
			prim = cdx.CryptoPrimitiveKEM
		}
		return algo(name, prim, quantumLevel(name))
	}
	cert := func(c Cert) cdx.BOMReference {
		pub := asset("crypto/public-key/"+c.Fingerprint, "public key of "+c.Subject, cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeRelatedCryptoMaterial,
			RelatedCryptoMaterialProperties: &cdx.RelatedCryptoMaterialProperties{
				Type:         cdx.RelatedCryptoMaterialTypePublicKey,
				AlgorithmRef: algo(c.Key, cdx.CryptoPrimitiveSignature, quantumLevel(c.Key)), Size: size(c.Bits),
			},
		}, nil)
		return asset("crypto/certificate/"+c.Fingerprint, c.Subject, cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeCertificate,
			CertificateProperties: &cdx.CertificateProperties{
				SubjectName: c.Subject, IssuerName: c.Issuer,
				NotValidBefore: c.NotBefore.Format(time.RFC3339), NotValidAfter: c.NotAfter.Format(time.RFC3339),
				SignatureAlgorithmRef: algo(c.Sig, cdx.CryptoPrimitiveSignature, quantumLevel(c.Sig)),
				SubjectPublicKeyRef:   pub, CertificateFormat: "X.509",
			},
		}, []cdx.Property{{Name: "pqready:sha256", Value: c.Fingerprint}})
	}

	for _, r := range results {
		if r.Err != "" {
			continue // the CBOM records what was observed; the reports list what could not be reached
		}
		var props []cdx.Property
		for _, f := range r.Findings {
			props = append(props, cdx.Property{Name: "pqready:finding", Value: f.Severity + " " + f.ID + ": " + f.Detail})
			if fx := fix(r, f.ID); fx != "" {
				props = append(props, cdx.Property{Name: "pqready:fix", Value: f.ID + ": " + fx})
			}
		}
		if r.Protocol == "file" {
			for _, c := range r.Certs {
				foundIn(cert(c), r.Addr)
			}
			for i, k := range r.Keys {
				typ := cdx.RelatedCryptoMaterialTypePublicKey
				if strings.Contains(k.Kind, "private") {
					typ = cdx.RelatedCryptoMaterialTypePrivateKey
				}
				m := &cdx.RelatedCryptoMaterialProperties{Type: typ, Size: size(k.Bits)}
				if k.Alg != "" {
					m.AlgorithmRef = algo(k.Alg, cdx.CryptoPrimitiveSignature, quantumLevel(k.Alg))
				}
				var kp []cdx.Property
				if k.Encrypted {
					kp = append(kp, cdx.Property{Name: "pqready:encrypted", Value: "true"})
				}
				foundIn(asset(fmt.Sprintf("crypto/%s/%s#%d", typ, r.Addr, i), cmp.Or(k.Alg, "unknown")+" "+k.Kind+" key",
					cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeRelatedCryptoMaterial, RelatedCryptoMaterialProperties: m}, kp), r.Addr)
			}
			var settings []cdx.Property
			for _, s := range r.Settings {
				settings = append(settings, cdx.Property{Name: "pqready:setting", Value: fmt.Sprintf("line %d: %s %s", s.Line, s.Name, s.Value)})
			}
			props = append(settings, props...)
			f := cdx.Component{BOMRef: "file:" + r.Addr, Type: cdx.ComponentTypeFile, Name: r.Addr}
			if len(props) > 0 {
				f.Properties = &props
			}
			comps = append(comps, f)
			continue
		}
		var refs []cdx.BOMReference
		pp := &cdx.CryptoProtocolProperties{Type: cdx.CryptoProtocolTypeTLS, Version: strings.TrimPrefix(r.Version, "TLS ")}
		if r.Protocol == "tls" {
			if r.Group != "" {
				refs = append(refs, kex(r.Group))
			}
			for _, g := range r.PQGroups {
				if g != r.Group {
					refs = append(refs, kex(g))
				}
			}
			if r.Cipher != "" {
				pp.CipherSuites = &[]cdx.CipherSuite{{Name: r.Cipher}}
			}
			for _, c := range r.Certs {
				refs = append(refs, cert(c))
			}
		} else {
			pp.Type = cdx.CryptoProtocolTypeSSH
			if v, _, ok := strings.Cut(strings.TrimPrefix(r.Banner, "SSH-"), "-"); ok {
				pp.Version = v
			}
			for _, k := range r.Kex {
				refs = append(refs, kex(k))
			}
			for _, k := range r.HostKeys {
				refs = append(refs, algo(k, cdx.CryptoPrimitiveSignature, quantumLevel(k)))
			}
			for _, c := range r.Ciphers {
				prim := cdx.CryptoPrimitiveBlockCipher
				if strings.Contains(c, "gcm") || strings.Contains(c, "poly1305") {
					prim = cdx.CryptoPrimitiveAE
				}
				refs = append(refs, algo(c, prim, nil))
			}
		}
		if len(refs) > 0 {
			pp.CryptoRefArray = &refs
		}
		head := []cdx.Property{{Name: "pqready:endpoint", Value: r.Addr}}
		if r.IP != "" {
			head = append(head, cdx.Property{Name: "pqready:ip", Value: r.IP})
		}
		if r.StartTLS != "" {
			head = append(head, cdx.Property{Name: "pqready:starttls", Value: r.StartTLS})
		}
		props = append(head, props...)
		asset("crypto/protocol/"+r.Protocol+"/"+r.Addr, strings.ToUpper(r.Protocol)+" "+r.Addr,
			cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeProtocol, ProtocolProperties: pp}, props)
	}
	if len(comps) > 0 {
		bom.Components = &comps
	}
	enc := cdx.NewBOMEncoder(w, cdx.BOMFileFormatJSON)
	enc.SetPretty(true)
	return enc.Encode(bom)
}

// quantumLevel is the NIST post-quantum security category: 0 for classical
// algorithms, nil where NIST assigns none (sntrup761).
func quantumLevel(name string) *int {
	n, l := strings.ToLower(name), 0
	switch {
	case strings.Contains(n, "mlkem1024") || strings.Contains(n, "ml-dsa-87"):
		l = 5
	case strings.Contains(n, "mlkem768") || strings.Contains(n, "ml-dsa-65"):
		l = 3
	case strings.Contains(n, "ml-dsa-44"):
		l = 2
	case strings.Contains(n, "sntrup"):
		return nil
	}
	return &l
}

func newUUID() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}
