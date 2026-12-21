//go:build integration

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/eleven-am/isis-sdk/go/integration/itstack"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "itstack:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	config, configured := itstack.ConfigFromEnv()
	if !configured {
		return errors.New("ISIS_SDK_IT_ISSUER is not set; see integration/README.md")
	}
	if len(args) == 0 {
		return errors.New("usage: itstack seed | itstack browse <url> --stop-at <prefix> --jar <file> | itstack signed-in --jar <file>")
	}
	switch args[0] {
	case "seed":
		return seed(config)
	case "browse":
		return browse(config, args[1:])
	case "signed-in":
		return signedIn(config, args[1:])
	}
	return fmt.Errorf("unknown command %q", args[0])
}

func seed(config itstack.Config) error {
	world, err := itstack.Seed(config)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(world)
}

func browse(config itstack.Config, args []string) error {
	flags := flag.NewFlagSet("browse", flag.ContinueOnError)
	stopAt := flags.String("stop-at", "", "URL prefix at which to stop following redirects")
	jar := flags.String("jar", "", "file that keeps the browser session between calls")
	location, err := splitLocation(flags, args)
	if err != nil {
		return err
	}
	if *stopAt == "" || *jar == "" {
		return errors.New("browse needs --stop-at and --jar")
	}
	session, err := itstack.OpenBrowser(config, *jar)
	if err != nil {
		return err
	}
	if err := session.EnsureSignedIn(); err != nil {
		return err
	}
	landed, err := session.Browse(location, *stopAt)
	if err != nil {
		return err
	}
	if err := session.SaveJar(); err != nil {
		return err
	}
	fmt.Println(landed)
	return nil
}

func signedIn(config itstack.Config, args []string) error {
	flags := flag.NewFlagSet("signed-in", flag.ContinueOnError)
	jar := flags.String("jar", "", "file that keeps the browser session between calls")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *jar == "" {
		return errors.New("signed-in needs --jar")
	}
	session, err := itstack.OpenBrowser(config, *jar)
	if err != nil {
		return err
	}
	active, err := session.SignedIn()
	if err != nil {
		return err
	}
	fmt.Println(active)
	return nil
}

func splitLocation(flags *flag.FlagSet, args []string) (string, error) {
	if len(args) == 0 {
		return "", errors.New("browse needs a URL")
	}
	if err := flags.Parse(args[1:]); err != nil {
		return "", err
	}
	return args[0], nil
}
