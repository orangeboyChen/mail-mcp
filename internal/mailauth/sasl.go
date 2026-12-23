package mailauth

import "strings"

const Mechanism = "XOAUTH2"

type SASL struct {
	User, Token string
	challenged  bool
}

func (s *SASL) Start() (string, []byte, error) {
	if s.User == "" || s.Token == "" || strings.ContainsAny(s.User+s.Token, "\x00\x01\r\n") {
		return "", nil, ErrInvalidToken
	}
	return Mechanism, []byte("user=" + s.User + "\x01auth=Bearer " + s.Token + "\x01\x01"), nil
}

func (s *SASL) Next(_ []byte) ([]byte, error) {
	// Gmail expects one empty response after its encoded rejection.
	if s.challenged {
		return nil, ErrInvalidToken
	}
	s.challenged = true
	return []byte{}, nil
}
