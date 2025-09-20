package oracle

import (
	"encoding/json"
	"oracle2/delphi"
)

type peerStore map[delphi.PublicKey]props

func (ps peerStore) MarshalJSON() ([]byte, error) {
	m := make(map[string]props)
	for k, v := range ps {
		m[k.String()] = v
	}
	return json.Marshal(m)
}

func (psPtr *peerStore) UnmarshalJSON(b []byte) error {
	ps := *psPtr
	var m map[string]props
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	for k, v := range m {
		pub, err := delphi.KeyFromString(k)
		if err != nil {
			return err
		}
		ps[delphi.PublicKey(pub)] = v
	}
	return nil
}
