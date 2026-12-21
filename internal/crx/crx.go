// Package crx — расширение браузера в формате CRX3 (Chrome, Edge): архив ZIP,
// подписанный ключом RSA. ID расширения — от открытого ключа: тот же ключ —
// тот же ID у каждой сборки. Так шлюз раздаёт своё расширение машинам офиса
// по групповой политике (DECISIONS, п. 123).
//
// Формат — components/crx_file/crx3.proto в Chromium: "Cr24", версия 3,
// длина заголовка, заголовок (protobuf CrxFileHeader), архив. Подпись —
// RSA PKCS #1 v1.5 с SHA-256 над "CRX3 SignedData\x00", длиной SignedData
// (4 байта, little-endian), SignedData и архивом.
package crx

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	magic        = "Cr24"
	signedPrefix = "CRX3 SignedData\x00"
	// Поля protobuf: CrxFileHeader.sha256_with_rsa = 2, sha256_with_ecdsa =
	// 3, signed_header_data = 10000; AsymmetricKeyProof.public_key = 1,
	// signature = 2; SignedData.crx_id = 1.
	fieldRSA, fieldECDSA, fieldSigned = 2, 3, 10000
	fieldKey, fieldSig, fieldID       = 1, 2, 1
)

// ID — ID расширения для открытого ключа spki (DER SubjectPublicKeyInfo):
// первые 16 байт его SHA-256, каждая шестнадцатеричная цифра — буква a…p.
func ID(spki []byte) string {
	sum := sha256.Sum256(spki)
	return letters(sum[:16])
}

// letters — байты ID буквами a…p.
func letters(id []byte) string {
	b := make([]byte, 0, 2*len(id))
	for _, c := range id {
		b = append(b, 'a'+c>>4, 'a'+c&0xf)
	}
	return string(b)
}

// PublicKey — открытый ключ key в DER (SubjectPublicKeyInfo): его base64 —
// поле "key" в manifest.json, с ним распакованное расширение получает тот
// же ID.
func PublicKey(key *rsa.PrivateKey) []byte {
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		panic(err) // у ключа RSA не бывает
	}
	return spki
}

// Pack — CRX3: архив zip, подписанный key.
func Pack(zip []byte, key *rsa.PrivateKey) ([]byte, error) {
	spki := PublicKey(key)
	sum := sha256.Sum256(spki)
	signed := field(fieldID, sum[:16])
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest(signed, zip))
	if err != nil {
		return nil, err
	}
	header := field(fieldRSA, append(field(fieldKey, spki), field(fieldSig, sig)...))
	header = append(header, field(fieldSigned, signed)...)
	out := make([]byte, 0, 12+len(header)+len(zip))
	out = append(out, magic...)
	out = binary.LittleEndian.AppendUint32(out, 3)
	out = binary.LittleEndian.AppendUint32(out, uint32(len(header)))
	out = append(out, header...)
	return append(out, zip...), nil
}

// Read — ID и архив из CRX3, каждая подпись проверена, и одна из них — ключом
// этого ID (ключ разработчика), как проверяет браузер.
func Read(crx []byte) (id string, zip []byte, err error) {
	if len(crx) < 12 || string(crx[:4]) != magic {
		return "", nil, errors.New("not a CRX file")
	}
	if v := binary.LittleEndian.Uint32(crx[4:]); v != 3 {
		return "", nil, fmt.Errorf("CRX version %d, not 3", v)
	}
	n := binary.LittleEndian.Uint32(crx[8:])
	if uint64(n) > uint64(len(crx)-12) {
		return "", nil, errors.New("the CRX header is longer than the file")
	}
	header, zip := crx[12:12+n], crx[12+n:]
	var proofs []proof
	var signed []byte
	err = fields(header, func(num int, b []byte) error {
		switch num {
		case fieldRSA, fieldECDSA:
			p := proof{ecdsa: num == fieldECDSA}
			if err := fields(b, func(num int, b []byte) error {
				switch num {
				case fieldKey:
					p.key = b
				case fieldSig:
					p.sig = b
				}
				return nil
			}); err != nil {
				return err
			}
			proofs = append(proofs, p)
		case fieldSigned:
			signed = b
		}
		return nil
	})
	if err != nil {
		return "", nil, err
	}
	var crxID []byte
	if err := fields(signed, func(num int, b []byte) error {
		if num == fieldID {
			crxID = b
		}
		return nil
	}); err != nil {
		return "", nil, err
	}
	if len(crxID) != 16 {
		return "", nil, errors.New("the CRX names no ID")
	}
	d := digest(signed, zip)
	developer := false
	for _, p := range proofs {
		pub, err := x509.ParsePKIXPublicKey(p.key)
		if err != nil {
			return "", nil, fmt.Errorf("a key of the CRX: %w", err)
		}
		switch k := pub.(type) {
		case *rsa.PublicKey:
			if p.ecdsa {
				return "", nil, errors.New("an RSA key among ECDSA proofs")
			}
			err = rsa.VerifyPKCS1v15(k, crypto.SHA256, d, p.sig)
		case *ecdsa.PublicKey:
			if !p.ecdsa || !ecdsa.VerifyASN1(k, d, p.sig) {
				err = errors.New("ECDSA signature does not match")
			}
		default:
			err = fmt.Errorf("a key of type %T", pub)
		}
		if err != nil {
			return "", nil, fmt.Errorf("a signature of the CRX: %w", err)
		}
		sum := sha256.Sum256(p.key)
		if bytes.Equal(sum[:16], crxID) {
			developer = true
		}
	}
	if !developer {
		return "", nil, errors.New("no signature by the key of the CRX's ID")
	}
	return letters(crxID), zip, nil
}

type proof struct {
	key, sig []byte
	ecdsa    bool
}

// digest — что подписано: префикс, длина SignedData, SignedData, архив.
func digest(signed, zip []byte) []byte {
	h := sha256.New()
	h.Write([]byte(signedPrefix))
	var n [4]byte
	binary.LittleEndian.PutUint32(n[:], uint32(len(signed)))
	h.Write(n[:])
	h.Write(signed)
	h.Write(zip)
	return h.Sum(nil)
}

// field — поле protobuf с байтами (тип 2, length-delimited).
func field(num int, b []byte) []byte {
	out := binary.AppendUvarint(nil, uint64(num)<<3|2)
	out = binary.AppendUvarint(out, uint64(len(b)))
	return append(out, b...)
}

// fields — поля сообщения protobuf b: f получает номер и байты каждого поля
// типа 2; поля других типов пропускаются.
func fields(b []byte, f func(num int, b []byte) error) error {
	for len(b) > 0 {
		tag, n := binary.Uvarint(b)
		if n <= 0 {
			return errors.New("the CRX header is broken")
		}
		b = b[n:]
		switch tag & 7 {
		case 0:
			if _, n = binary.Uvarint(b); n <= 0 {
				return errors.New("the CRX header is broken")
			}
			b = b[n:]
		case 1, 5:
			w := 8
			if tag&7 == 5 {
				w = 4
			}
			if len(b) < w {
				return errors.New("the CRX header is broken")
			}
			b = b[w:]
		case 2:
			l, n := binary.Uvarint(b)
			if n <= 0 || l > uint64(len(b)-n) {
				return errors.New("the CRX header is broken")
			}
			if err := f(int(tag>>3), b[n:n+int(l)]); err != nil {
				return err
			}
			b = b[n+int(l):]
		default:
			return errors.New("the CRX header is broken")
		}
	}
	return nil
}
