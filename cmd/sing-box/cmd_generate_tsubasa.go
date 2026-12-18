package main

import (
	"crypto/rand"
	"encoding/hex"
	"os"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/transport/tsubasa"

	"github.com/spf13/cobra"
)

var tsubasaOutputHex bool

var commandGenerateTsubasaPSK = &cobra.Command{
	Use:   "tsubasa-psk [password]",
	Short: "Generate or derive Tsubasa pre-shared key",
	Args:  cobra.MaximumNArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		err := generateTsubasaPSK(args)
		if err != nil {
			log.Fatal(err)
		}
	},
}

func init() {
	commandGenerateTsubasaPSK.Flags().BoolVar(&tsubasaOutputHex, "hex", false, "Output hex string instead of base64")
	commandGenerate.AddCommand(commandGenerateTsubasaPSK)
}

func generateTsubasaPSK(args []string) error {
	var psk []byte
	if len(args) == 1 {
		psk = tsubasa.DerivePSK(args[0])
	} else {
		psk = make([]byte, tsubasa.PSKSize)
		if _, err := rand.Read(psk); err != nil {
			return err
		}
	}
	if tsubasaOutputHex {
		_, err := os.Stdout.WriteString(hex.EncodeToString(psk) + "\n")
		return err
	}
	_, err := os.Stdout.WriteString(tsubasa.FormatPSK(psk) + "\n")
	return err
}
