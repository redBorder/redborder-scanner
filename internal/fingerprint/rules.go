package fingerprint

import (
	"regexp"
	"strings"

	"redborder-scanner/internal/report"
	"redborder-scanner/internal/rules"
)

// matchProducts returns every product recognised in text using pack's banner
// rules (falling back to rules.Default() when pack is nil).
func matchProducts(pack *rules.Pack, text string) (products []string, versions []string, cpes []report.CPE, service string) {
	if pack == nil {
		pack = rules.Default()
	}
	seenProd := map[string]bool{}
	for _, rule := range pack.BannerRules {
		if rule.Compiled == nil {
			continue
		}
		m := rule.Compiled.FindStringSubmatch(text)
		if m == nil || seenProd[rule.Product] {
			continue
		}
		seenProd[rule.Product] = true
		ver := ""
		if len(m) > 1 {
			ver = strings.TrimRight(m[1], ".")
		}
		products = append(products, rule.Product)
		versions = append(versions, ver)
		if service == "" && rule.Service != "" {
			service = rule.Service
		}
		if rule.Vendor != "" && ver != "" {
			part := rule.Part
			if part == "" {
				part = "a"
			}
			cpes = append(cpes, makeCPE(part, rule.Vendor, rule.CPEProduct, ver))
		}
	}
	return
}

// makeCPE splits versions such as "7.4p1" into version 7.4 / update p1, the
// way NVD stores OpenSSH and friends.
var verUpdateRe = regexp.MustCompile(`^([0-9][0-9.]*[0-9])(p[0-9]+)$`)

func makeCPE(part, vendor, product, version string) report.CPE {
	c := report.CPE{Part: part, Vendor: vendor, Product: product, Version: strings.ToLower(version)}
	if m := verUpdateRe.FindStringSubmatch(c.Version); m != nil {
		c.Version, c.Update = m[1], m[2]
	}
	return c
}
