package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"

	"github.com/andybalholm/brotli"
	"golang.org/x/crypto/cryptobyte"
)

// Use the same chain-size ceiling for both certificate representations.
const maxCertificateMessage = 1 << 20

func certificateBody(typ byte, body []byte) ([]byte, error) {
	if typ == 11 {
		if len(body) > maxCertificateMessage {
			return nil, errors.New("certificate message too large")
		}
		return body, nil
	}
	r := cryptobyte.String(body)
	var algorithm uint16
	var length uint32
	var compressed cryptobyte.String
	if !r.ReadUint16(&algorithm) || algorithm != 2 || !r.ReadUint24(&length) ||
		length == 0 || length > maxCertificateMessage ||
		!r.ReadUint24LengthPrefixed(&compressed) || compressed.Empty() || !r.Empty() {
		return nil, errors.New("invalid Brotli CompressedCertificate")
	}
	out, err := io.ReadAll(io.LimitReader(brotli.NewReader(bytes.NewReader(compressed)), int64(length)+1))
	if err != nil || len(out) != int(length) {
		return nil, errors.New("invalid compressed certificate body")
	}
	return out, nil
}

func verifyCertificate(body []byte, host string, roots *x509.CertPool) (*x509.Certificate, error) {
	r := cryptobyte.String(body)
	var context, chain cryptobyte.String
	if !r.ReadUint8LengthPrefixed(&context) || !context.Empty() ||
		!r.ReadUint24LengthPrefixed(&chain) || chain.Empty() || !r.Empty() {
		return nil, errors.New("invalid server certificate list")
	}
	opts := x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: x509.NewCertPool()}
	var leaf *x509.Certificate
	for !chain.Empty() {
		var der, exts cryptobyte.String
		if !chain.ReadUint24LengthPrefixed(&der) || !chain.ReadUint16LengthPrefixed(&exts) {
			return nil, errors.New("invalid server certificate entry")
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		if leaf == nil {
			leaf = cert
		} else {
			opts.Intermediates.AddCert(cert)
		}
	}
	if _, err := leaf.Verify(opts); err != nil {
		return nil, fmt.Errorf("verify server certificate: %w", err)
	}
	return leaf, nil
}

func verifyServerSignature(body []byte, leaf *x509.Certificate, transcriptHash []byte) error {
	r := cryptobyte.String(body)
	var scheme uint16
	var sig cryptobyte.String
	if !r.ReadUint16(&scheme) || !r.ReadUint16LengthPrefixed(&sig) || !r.Empty() {
		return errors.New("malformed CertificateVerify")
	}
	var hash crypto.Hash
	var curve elliptic.Curve
	switch tls.SignatureScheme(scheme) {
	case tls.ECDSAWithP256AndSHA256:
		hash, curve = crypto.SHA256, elliptic.P256()
	case tls.ECDSAWithP384AndSHA384:
		hash, curve = crypto.SHA384, elliptic.P384()
	case tls.PSSWithSHA256:
		hash = crypto.SHA256
	case tls.PSSWithSHA384:
		hash = crypto.SHA384
	case tls.PSSWithSHA512:
		hash = crypto.SHA512
	default:
		return fmt.Errorf("unsupported TLS 1.3 CertificateVerify scheme %#04x", scheme)
	}
	h := hash.New()
	h.Write(bytes.Repeat([]byte{' '}, 64))
	h.Write([]byte("TLS 1.3, server CertificateVerify\x00"))
	h.Write(transcriptHash)
	digest := h.Sum(nil)
	if curve != nil {
		key, ok := leaf.PublicKey.(*ecdsa.PublicKey)
		if ok && key.Curve == curve && ecdsa.VerifyASN1(key, digest, sig) {
			return nil
		}
	} else if key, ok := leaf.PublicKey.(*rsa.PublicKey); ok {
		return rsa.VerifyPSS(key, hash, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	}
	return errors.New("invalid server CertificateVerify signature")
}
