package oidc

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
)

// AESProtector is an explicit host-managed AES-256-GCM key ring for client
// secrets, following the TOTP seed protector. Load keys from the host's secret
// manager, never the provider database. Keep old keys while rotating; new
// secrets use the active key. This helper does not provision, persist, rotate
// or back up keys, and it does not rewrap existing ciphertext.
type AESProtector struct {
	active uint32
	keys   map[uint32]cipher.AEAD
}

var _ SecretProtector = (*AESProtector)(nil)

func NewAESProtector(
	active uint32,
	keys map[uint32][]byte,
) (*AESProtector, error) {
	if active == 0 || len(keys) == 0 || len(keys) > 32 {
		return nil, ErrConfig
	}

	p := &AESProtector{
		active: active,
		keys:   make(map[uint32]cipher.AEAD, len(keys)),
	}

	for id, key := range keys {
		if id == 0 || len(key) != 32 {
			return nil, ErrConfig
		}

		nonzero := false
		for _, b := range key {
			nonzero = nonzero || b != 0
		}

		if !nonzero {
			return nil, ErrConfig
		}

		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, ErrConfig
		}

		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, ErrConfig
		}

		p.keys[id] = aead
	}

	if p.keys[active] == nil {
		return nil, ErrConfig
	}

	return p, nil
}

func (p *AESProtector) Seal(
	ctx context.Context,
	binding string,
	secret []byte,
) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if binding == "" || len(secret) == 0 || len(secret) > maxSecret {
		return nil, ErrConfig
	}

	aead := p.keys[p.active]
	header := make([]byte, 4+aead.NonceSize())
	binary.BigEndian.PutUint32(header, p.active)

	_, _ = rand.Read(header[4:])

	return aead.Seal(header, header[4:], secret, []byte(binding)), nil
}

func (p *AESProtector) Open(
	ctx context.Context,
	binding string,
	sealed []byte,
) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if len(sealed) < 4 || binding == "" {
		return nil, ErrConfig
	}

	aead := p.keys[binary.BigEndian.Uint32(sealed[:4])]
	if aead == nil || len(sealed) < 4+aead.NonceSize()+aead.Overhead() {
		return nil, ErrConfig
	}

	secret, err := aead.Open(
		nil,
		sealed[4:4+aead.NonceSize()],
		sealed[4+aead.NonceSize():],
		[]byte(binding),
	)
	if err != nil {
		return nil, ErrConfig
	}

	return secret, nil
}
