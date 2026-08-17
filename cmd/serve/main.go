package main

import (
	"flag"
	"os"

	"go.uber.org/zap"
)

func main() {
	validate := flag.Bool("validate", false, "load and validate configuration, then exit")
	migrate := flag.Bool("migrate", false, "apply the database schema, then exit")
	reapNow := flag.Bool("reap-now", false, "delete reputation rows past retention, then exit")
	reap := flag.Bool("reap", true, "run the retention reaper in this process")
	flag.Parse()

	zap.ReplaceGlobals(newLogger("info"))

	var err error
	switch {
	case *migrate:
		err = runMigrate()
	case *reapNow:
		err = runReapOnce()
	default:
		err = run(*validate, *reap)
	}
	if err != nil {
		zap.L().Error("fatal", zap.Error(err))
		os.Exit(1)
	}
}
