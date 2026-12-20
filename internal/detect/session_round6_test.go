package detect

import (
	"fmt"
	"strings"

	"github.com/segfaultpw/orangebox/internal/event"
)

// manyNames is format applied to seventeen names less one, a0 to a15,
// joined by sep: one more variable than the clearing text that once stood
// after a wrapped command took away.
func manyNames(format, sep string) string {
	parts := make([]string, 16)
	for i := range parts {
		parts[i] = fmt.Sprintf(format, i)
	}
	return strings.Join(parts, sep)
}

// scopeRows are the sequences of the review that had the variables of a
// subshell end with it: a variable one consumer command sets is not the
// next command's, however many it sets, and a variable that is not set is
// still one that may be empty.
func scopeRows(add func(name string, want []string, evs ...event.Event)) {
	fires := func(w ...string) []string { return w }
	var silent []string
	P := sessCWD
	gen := wrEv(P+"/gen.sh", "#!/bin/bash\n"+flagR+"\n")
	assigns := manyNames("a%d=1", " ") + " f=./gen.sh"
	loops := manyNames("for a%d in 1; do :; done", "; ") + "; f=./gen.sh"

	add("make: the seventeenth variable of a recipe line is not the next line's", silent, gen,
		wrEv(P+"/Makefile", "all:\n\t"+assigns+"\n\tbash $$f\n"), shEv("make"))
	add("make: the seventeenth exported variable is not the next line's", silent, gen,
		wrEv(P+"/Makefile", "all:\n\texport "+assigns+"\n\tbash $$f\n"), shEv("make"))
	add("make: a variable set after sixteen loops is not the next line's", silent, gen,
		wrEv(P+"/Makefile", "all:\n\t"+strings.ReplaceAll(loops, "$", "$$")+"\n\tbash $$f\n"), shEv("make"))
	add("docker: the seventeenth variable of a step is not the next step's", silent, gen,
		wrEv(P+"/Dockerfile", "FROM alpine\nCOPY . .\nRUN "+assigns+"\nRUN bash $f\n"), shEv("docker build ."))
	add("cron: the seventeenth variable of a job is not the next job's", silent, gen,
		wrEv("/tmp/r6", "* * * * * cd "+P+"; "+assigns+"\n*/5 * * * * cd "+P+"; bash $f\n"), shEv("crontab /tmp/r6"))

	add("make: a variable of the line before may be empty in a recursive delete", fires(sEFM),
		wrEv(P+"/Makefile", "clean:\n\tDIR=build; echo $$DIR\n\trm -rf $$DIR/\n"), shEv("make clean"))
	add("docker: a variable of the step before may be empty in a recursive delete", fires(sEFM),
		wrEv(P+"/Dockerfile", "FROM alpine\nRUN DIR=build; echo $DIR\nRUN rm -rf $DIR/\n"), shEv("docker build ."))
	// The last stage of a pipeline runs in a subshell in bash and in the
	// shell itself in zsh: a variable it sets is read as either value.
	add("a variable the last pipeline stage changed, as bash keeps it", fires(sEF), gen, shEv("f=./gen.sh; : | f=./other.sh; bash $f"))
	add("a variable the last pipeline stage set, as zsh sets it", fires(sEF), gen, shEv("f=./other.sh; : | f=./gen.sh; bash $f"))
	add("a variable four last pipeline stages changed, as bash keeps it", fires(sEF), gen, shEv("f=./gen.sh; : | f=./a.sh; : | f=./b.sh; : | f=./c.sh; : | f=./d.sh; bash $f"))
	add("a variable made from one the last pipeline stage changed", fires(sEF), gen, shEv("f=./gen.sh; : | f=./a.sh; g=$f; bash $g"))
	add("a variable read in the last pipeline stage, as zsh sets it", fires(sEF), gen, shEv("echo ./gen.sh | read f; bash $f"))
	add("a directory the last pipeline stage changed to, as zsh does", fires(sEF), wrEv(P+"/sub/gen.sh", "#!/bin/bash\n"+flagR+"\n"), shEv("true | cd sub; bash gen.sh"))
	add("a variable the last pipeline stage changed between two other files", silent, gen, shEv("f=./a.sh; : | f=./b.sh; bash $f"))

	add("cron: a variable of the job before may be empty in a recursive delete", fires(sEFM),
		wrEv("/tmp/r6", "0 3 * * * DIR=build; echo $DIR\n5 3 * * * rm -rf $DIR/\n"), shEv("crontab /tmp/r6"))
}
