package oracle

import "oracle2/delphi"

type Oracle struct {
	Props map[string]string `json:"props"`
	Key   delphi.KeyPair    `json:"key"`
}
