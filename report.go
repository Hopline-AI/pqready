package main

import (
	"cmp"
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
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

type summary struct{ Endpoints, Scanned, Ready, High int }

func summarise(results []*Result) summary {
	s := summary{Endpoints: len(results)}
	for _, r := range results {
		if r.Err != "" {
			continue
		}
		s.Scanned++
		ready := true
		for _, f := range r.Findings {
			if f.ID == "kex-not-pq" || f.ID == "kex-below-policy" {
				ready = false
			}
			if f.Severity == high {
				s.High++
			}
		}
		if ready {
			s.Ready++
		}
	}
	return s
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
		if r.Protocol == "tls" {
			fmt.Fprintf(w, "%s  %s · %s · %s\n", addr, r.Version, cmp.Or(r.Group, "RSA key transport"), r.Cipher)
		} else {
			fmt.Fprintf(w, "%s  SSH · %s\n", r.Addr, r.Banner)
		}
		fmt.Fprintf(w, "  post-quantum key exchange: %s\n", cmp.Or(strings.Join(pqOffered(r), ", "), "none"))
		for _, f := range r.Findings {
			fmt.Fprintf(w, "  %-8s %s  %s\n", f.Severity, f.ID, f.Detail)
		}
		fmt.Fprintln(w)
	}
	s := summarise(results)
	fmt.Fprintf(w, "%d endpoints · %d scanned · %d meet the %s key-exchange policy · %d high findings\n", s.Endpoints, s.Scanned, s.Ready, p.Name, s.High)
}

//go:embed report.html
var reportHTML string

var reportTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"join":  strings.Join,
	"lower": strings.ToLower,
	"pq":    pqOffered,
	"date":  func(t time.Time) string { return t.Format("2006-01-02") },
}).Parse(reportHTML))

func writeHTML(w io.Writer, results []*Result, p Policy, at time.Time) error {
	return reportTmpl.Execute(w, map[string]any{
		"Version": version, "Policy": p, "At": at.Format("2 Jan 2006, 15:04 MST"),
		"Results": results, "Summary": summarise(results),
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
	seen := map[string]bool{}
	asset := func(ref, name string, cp cdx.CryptoProperties, props []cdx.Property) cdx.BOMReference {
		if !seen[ref] {
			seen[ref] = true
			c := cdx.Component{BOMRef: ref, Type: cdx.ComponentTypeCryptographicAsset, Name: name, CryptoProperties: &cp}
			if len(props) > 0 {
				c.Properties = &props
			}
			comps = append(comps, c)
		}
		return cdx.BOMReference(ref)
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

	for _, r := range results {
		if r.Err != "" {
			continue // the CBOM records what was observed; the reports list what could not be reached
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
				keyRef := algo(c.Key, cdx.CryptoPrimitiveSignature, quantumLevel(c.Key))
				bits := &c.Bits
				if c.Bits == 0 {
					bits = nil
				}
				pub := asset("crypto/public-key/"+c.Fingerprint, "public key of "+c.Subject, cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeRelatedCryptoMaterial,
					RelatedCryptoMaterialProperties: &cdx.RelatedCryptoMaterialProperties{
						Type: cdx.RelatedCryptoMaterialTypePublicKey, AlgorithmRef: keyRef, Size: bits,
					},
				}, nil)
				refs = append(refs, asset("crypto/certificate/"+c.Fingerprint, c.Subject, cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeCertificate,
					CertificateProperties: &cdx.CertificateProperties{
						SubjectName: c.Subject, IssuerName: c.Issuer,
						NotValidBefore: c.NotBefore.Format(time.RFC3339), NotValidAfter: c.NotAfter.Format(time.RFC3339),
						SignatureAlgorithmRef: algo(c.Sig, cdx.CryptoPrimitiveSignature, quantumLevel(c.Sig)),
						SubjectPublicKeyRef:   pub, CertificateFormat: "X.509",
					},
				}, []cdx.Property{{Name: "pqready:sha256", Value: c.Fingerprint}}))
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
		props := []cdx.Property{{Name: "pqready:endpoint", Value: r.Addr}}
		for _, f := range r.Findings {
			props = append(props, cdx.Property{Name: "pqready:finding", Value: f.Severity + " " + f.ID + ": " + f.Detail})
		}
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
