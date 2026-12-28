package main

import (
	"fmt"
	"strconv"
	"strings"
)

func pick(in *input, c Config, entry bool, label, old string) string {
	var ids []string
	if entry {
		for j, v := range c.Entries {
			kind := v.kind()
			fmt.Printf("  #%d  %s · %s · %d → %s\n", j+1, v.ID, kind, v.Port, v.Exit)
			ids = append(ids, v.ID)
		}
	} else {
		for j, v := range c.Exits {
			fmt.Printf("  #%d  %s · %s · %s\n", j+1, v.ID, v.Kind, mode(v.Network))
			ids = append(ids, v.ID)
		}
	}
	id := in.get(label+"（ID 或 #序号，/ 返回）", old)
	if strings.HasPrefix(id, "#") {
		n, e := strconv.Atoi(id[1:])
		if e != nil || n < 1 || n > len(ids) {
			fmt.Println("序号无效")
			return "/"
		}
		return ids[n-1]
	}
	return id
}
