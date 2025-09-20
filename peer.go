package oracle

import (
	"encoding/json"
	"io"
	"oracle2/delphi"
)

type Peer struct {
	Props     map[string]string `json:"props"`
	PublicKey delphi.PublicKey  `json:"pubkey"`
}

func (p *Peer) NickName() string {
	return p.PublicKey.Nickname()
}

func (p *Peer) Save(w io.Writer) error {
	delphi.Key(p.PublicKey).MustBeValid()
	enc := json.NewEncoder(w)
	enc.SetIndent("", "\t")
	return enc.Encode(p)
}
