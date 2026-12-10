package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"syscall/js"
	"time"
)

func certificates(input string) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for rest := bytes.TrimSpace([]byte(input)); len(rest) > 0; {
		// Decode one complete block at a time. pem.Decode alone skips malformed prefixes.
		const begin, end = "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----"
		i := bytes.Index(rest, []byte(end))
		if !bytes.HasPrefix(rest, []byte(begin)) || i < 0 || bytes.Count(rest[:i], []byte(begin)) != 1 {
			return nil, errors.New("证书 PEM 格式无效")
		}
		block, _ := pem.Decode(rest[:i+len(end)])
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, errors.New("证书 PEM 格式无效")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("证书解析失败：%w", err)
		}
		certs = append(certs, cert)
		rest = bytes.TrimSpace(rest[i+len(end):])
	}
	if len(certs) == 0 {
		return nil, errors.New("请粘贴 PEM 证书")
	}
	return certs, nil
}

func certificateReport(chain, anchors string, verify bool) (string, error) {
	certs, err := certificates(chain)
	if err != nil {
		return "", err
	}
	leaf := certs[0]
	if !verify {
		fingerprint := sha256.Sum256(leaf.Raw)
		return fmt.Sprintf("SHA-256 指纹\n%s\n\n版本：%d\n序列号：%X\n主体：%s\n颁发者：%s\n生效时间：%s\n到期时间：%s\n公钥算法：%s\n签名算法：%s\nCA：%t\nDNS 名称：%s\nIP 地址：%v",
			strings.ReplaceAll(fmt.Sprintf("% x", fingerprint), " ", ":"), leaf.Version, leaf.SerialNumber, leaf.Subject, leaf.Issuer,
			leaf.NotBefore.UTC().Format(time.RFC3339), leaf.NotAfter.UTC().Format(time.RFC3339),
			leaf.PublicKeyAlgorithm, leaf.SignatureAlgorithm, leaf.IsCA, strings.Join(leaf.DNSNames, ", "), leaf.IPAddresses), nil
	}
	roots, err := certificates(anchors)
	if err != nil {
		return "", fmt.Errorf("可信根：%w", err)
	}
	opts := x509.VerifyOptions{Roots: x509.NewCertPool(), Intermediates: x509.NewCertPool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}
	for _, cert := range roots {
		opts.Roots.AddCert(cert)
	}
	for _, cert := range certs[1:] {
		opts.Intermediates.AddCert(cert)
	}
	if _, err := leaf.Verify(opts); err != nil {
		return "", fmt.Errorf("证书链验证失败：%w", err)
	}
	return "证书链验证通过。信任锚为本次提供的根证书。", nil
}

func certificateTool(this js.Value, args []js.Value) interface{} {
	if len(args) != 3 || args[0].Type() != js.TypeString || args[1].Type() != js.TypeString || args[2].Type() != js.TypeBoolean {
		return map[string]interface{}{"error": "缺少证书参数"}
	}
	result, err := certificateReport(args[0].String(), args[1].String(), args[2].Bool())
	if err != nil {
		return map[string]interface{}{"error": err.Error()}
	}
	return map[string]interface{}{"result": result}
}
