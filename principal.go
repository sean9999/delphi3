package oracle

import (
	"encoding/json"
	"io"
	"oracle2/delphi"
)

type props = map[string]string

type peerStore = map[delphi.PublicKey]bool

type Principal struct {
	Props   props          `json:"props"`
	KeyPair delphi.KeyPair `json:"keypair"`
	Peers   peerStore      `json:"peers"`
}

//func (pr *Principal) MarshalJSON() ([]byte, error) {
//	pr.Props["nick"] = pr.NickName()
//	return json.Marshal(pr)
//}
//
//func (pr *Principal) UnmarshalJSON(b []byte) error {
//	err := json.Unmarshal(b, pr)
//	if err != nil {
//		return err
//	}
//	delete(pr.Props, "nick")
//	return nil
//}

func (pr *Principal) Save(w io.Writer) error {
	//pr.MustBeValid()
	//enc := json.NewEncoder(w)
	//enc.SetIndent("", "\t")
	//return enc.Encode(pr)
	j, err := json.Marshal(pr)
	if err != nil {
		return err
	}
	_, err = w.Write(j)
	return err
}

func LoadPrincipal(r io.Reader) (*Principal, error) {
	p := new(Principal)
	p.Props = make(props)
	p.Peers = make(peerStore)
	dec := json.NewDecoder(r)
	err := dec.Decode(p)
	return p, err
}

func NewPrincipal(randy io.Reader) *Principal {
	keypair := delphi.NewKeyPair(randy)
	keypair[0].MustBeValid()
	keypair[1].MustBeValid()
	props := make(props)
	return &Principal{
		Props:   props,
		KeyPair: keypair,
		Peers:   make(peerStore),
	}
}

func (pr *Principal) MustBeValid() {
	pr.KeyPair[0].MustBeValid()
	pr.KeyPair[1].MustBeValid()
	if pr.Props == nil {
		panic("nil props")
	}
}

func (pr *Principal) NickName() string {
	pr.MustBeValid()
	return pr.KeyPair.PublicKey().Nickname()
}

func (pr *Principal) AsPeer() Peer {
	pr.MustBeValid()
	return Peer{
		Props:     pr.Props,
		PublicKey: pr.KeyPair.PublicKey(),
	}
}
