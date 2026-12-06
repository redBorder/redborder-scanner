package fingerprint

import (
	"regexp"
	"strings"

	"redborder-scanner/internal/report"
)

// productRule recognises a product in a banner or header and maps it to the
// CPE 2.3 vendor/product used by NVD.
type productRule struct {
	re      *regexp.Regexp // group 1, when present, is the version
	product string         // display name
	part    string
	vendor  string
	cpeProd string
	service string // service name when the rule is conclusive
}

func r(expr, product, vendor, cpeProd, service string) productRule {
	return productRule{re: regexp.MustCompile(expr), product: product, part: "a", vendor: vendor, cpeProd: cpeProd, service: service}
}

// Banner rules, tried in order; the first match per "family" wins.
var bannerRules = []productRule{
	// SSH
	r(`OpenSSH_for_Windows_([0-9][\w.]*)`, "OpenSSH for Windows", "microsoft", "openssh", "ssh"),
	r(`OpenSSH_([0-9][\w.]*)`, "OpenSSH", "openbsd", "openssh", "ssh"),
	r(`dropbear_([0-9][\w.]*)`, "Dropbear SSH", "dropbear_ssh_project", "dropbear_ssh", "ssh"),
	r(`libssh[_-]([0-9][\w.]*)`, "libssh", "libssh", "libssh", "ssh"),
	r(`ROSSSH`, "MikroTik RouterOS sshd", "", "", "ssh"),
	r(`Cisco-([0-9][\w.]*)`, "Cisco SSH", "", "", "ssh"),
	// FTP
	r(`vsFTPd ([0-9][\w.]*)`, "vsftpd", "vsftpd_project", "vsftpd", "ftp"),
	r(`ProFTPD ([0-9][\w.]*)`, "ProFTPD", "proftpd", "proftpd", "ftp"),
	r(`Pure-FTPd`, "Pure-FTPd", "", "", "ftp"),
	r(`FileZilla Server(?: version)? ([0-9][\w.]*)`, "FileZilla Server", "filezilla-project", "filezilla_server", "ftp"),
	r(`Microsoft FTP Service`, "Microsoft FTP Service", "", "", "ftp"),
	// mail
	r(`Exim ([0-9][\w.]*)`, "Exim", "exim", "exim", "smtp"),
	r(`Sendmail ([0-9][\w./]*)`, "Sendmail", "sendmail", "sendmail", "smtp"),
	r(`Postfix`, "Postfix", "", "", "smtp"),
	r(`Microsoft ESMTP MAIL Service`, "Microsoft Exchange SMTP", "", "", "smtp"),
	r(`Dovecot`, "Dovecot", "", "", ""),
	// web servers (Server header)
	r(`Apache/([0-9][\w.]*)`, "Apache httpd", "apache", "http_server", "http"),
	r(`nginx/([0-9][\w.]*)`, "nginx", "f5", "nginx", "http"),
	r(`openresty/([0-9][\w.]*)`, "OpenResty", "openresty", "openresty", "http"),
	r(`Microsoft-IIS/([0-9][\w.]*)`, "Microsoft IIS", "microsoft", "internet_information_services", "http"),
	r(`lighttpd/([0-9][\w.]*)`, "lighttpd", "lighttpd", "lighttpd", "http"),
	r(`Jetty\(([0-9][\w.]*)`, "Jetty", "eclipse", "jetty", "http"),
	r(`Apache Tomcat/([0-9][\w.]*)`, "Apache Tomcat", "apache", "tomcat", "http"),
	r(`Caddy`, "Caddy", "", "", "http"),
	r(`Werkzeug/([0-9][\w.]*)`, "Werkzeug", "palletsprojects", "werkzeug", "http"),
	r(`gunicorn/([0-9][\w.]*)`, "gunicorn", "gunicorn", "gunicorn", "http"),
	r(`Kestrel`, "Kestrel", "", "", "http"),
	r(`GoAhead-Webs`, "GoAhead WebServer", "", "", "http"),
	r(`Boa/([0-9][\w.]*)`, "Boa", "boa", "boa", "http"),
	r(`mini_httpd/([0-9][\w.]*)`, "mini_httpd", "acme", "mini_httpd", "http"),
	r(`thttpd/([0-9][\w.]*)`, "thttpd", "acme", "thttpd", "http"),
	r(`Microsoft-HTTPAPI/([0-9][\w.]*)`, "Microsoft HTTPAPI", "", "", "http"),
	// components that appear alongside the server
	r(`OpenSSL/([0-9][\w.]*)`, "OpenSSL", "openssl", "openssl", ""),
	r(`PHP/([0-9][\w.]*)`, "PHP", "php", "php", ""),
	r(`mod_ssl/([0-9][\w.]*)`, "mod_ssl", "modssl", "mod_ssl", ""),
	r(`Phusion_Passenger/([0-9][\w.]*)`, "Phusion Passenger", "phusion", "passenger", ""),
}

// matchProducts returns every product recognised in text.
func matchProducts(text string) (products []string, versions []string, cpes []report.CPE, service string) {
	seenProd := map[string]bool{}
	for _, rule := range bannerRules {
		m := rule.re.FindStringSubmatch(text)
		if m == nil || seenProd[rule.product] {
			continue
		}
		seenProd[rule.product] = true
		ver := ""
		if len(m) > 1 {
			ver = strings.TrimRight(m[1], ".")
		}
		products = append(products, rule.product)
		versions = append(versions, ver)
		if service == "" && rule.service != "" {
			service = rule.service
		}
		if rule.vendor != "" && ver != "" {
			cpes = append(cpes, makeCPE(rule.part, rule.vendor, rule.cpeProd, ver))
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

// wellKnownNames names the service of a port when no probe identified it.
var wellKnownNames = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 69: "tftp", 80: "http", 88: "kerberos",
	102: "iso-tsap (S7comm)", 110: "pop3", 111: "rpcbind", 123: "ntp", 135: "msrpc", 139: "netbios-ssn",
	143: "imap", 161: "snmp", 179: "bgp", 389: "ldap", 443: "https", 445: "microsoft-ds", 465: "smtps",
	500: "isakmp", 502: "modbus", 512: "rexec", 513: "rlogin", 514: "rsh", 515: "printer", 587: "submission",
	623: "ipmi", 631: "ipp", 636: "ldaps", 873: "rsync", 902: "vmware-auth", 993: "imaps", 995: "pop3s",
	1433: "ms-sql", 1521: "oracle", 1723: "pptp", 1883: "mqtt", 1900: "ssdp", 1911: "niagara-fox",
	2049: "nfs", 2375: "docker", 2376: "docker-tls", 2379: "etcd", 2404: "iec-104", 3268: "globalcatalog",
	3306: "mysql", 3389: "ms-wbt-server", 4840: "opc-ua", 4911: "niagara-fox-tls", 5060: "sip",
	5432: "postgresql", 5672: "amqp", 5900: "vnc", 5985: "wsman", 5986: "wsmans", 6379: "redis",
	6443: "kubernetes", 8080: "http-proxy", 8443: "https-alt", 9042: "cassandra", 9092: "kafka",
	9100: "jetdirect", 9200: "elasticsearch", 9600: "omron-fins", 10050: "zabbix-agent",
	10250: "kubelet", 11211: "memcached", 20000: "dnp3", 27017: "mongodb", 44818: "ethernet-ip",
	47808: "bacnet", 18245: "ge-srtp", 1962: "pcworx", 789: "redlion-crimson", 5007: "melsec",
}

// otPorts are industrial protocols: exposing them is a finding by itself.
var otPorts = map[int]string{
	102: "Siemens S7 (ISO-TSAP)", 502: "Modbus/TCP", 789: "Red Lion Crimson", 1911: "Niagara Fox",
	1962: "PCWorx", 2404: "IEC 60870-5-104", 4840: "OPC UA", 4911: "Niagara Fox TLS",
	5007: "Mitsubishi MELSEC", 9600: "Omron FINS", 18245: "GE SRTP", 20000: "DNP3",
	44818: "EtherNet/IP", 47808: "BACnet/IP",
}

// tlsPorts are tried with TLS before plain text.
var tlsPorts = map[int]bool{
	443: true, 465: true, 636: true, 993: true, 995: true, 2376: true, 3269: true, 4443: true, 4911: true,
	5061: true, 5986: true, 6443: true, 8443: true, 9443: true, 10443: true, 12443: true, 8834: true,
	10250: true, 8531: true, 2083: true, 2087: true, 2096: true,
}
