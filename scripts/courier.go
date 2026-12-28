// Source of the courier specimen: an ordinary program, compiled so there is real machine code to look at.
package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

type parcel struct {
	ID    string   `json:"id"`
	Stops []string `json:"stops"`
}

func main() {
	var ps []parcel
	if err := json.NewDecoder(os.Stdin).Decode(&ps); err != nil {
		fmt.Fprintln(os.Stderr, "courier: cannot read manifest:", err)
		os.Exit(1)
	}
	sort.Slice(ps, func(i, j int) bool { return ps[i].ID < ps[j].ID })
	for _, p := range ps {
		fmt.Printf("%x  %s  %s\n", sha256.Sum256([]byte(p.ID)), p.ID, strings.Join(p.Stops, " > "))
	}
}
