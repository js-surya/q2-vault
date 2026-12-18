// Package card knows where Q2 Pod keeps card apps: /mnt/mmc/.<id>, and from Q2 Pod 2.0.6 also
// /mnt/mmc/.q2/apps/<id> for an app whose q2app says relocatable=1.
package card

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Apps is the folder of relocated apps, under the card.
const Apps = ".q2/apps"

// Pod is Q2 Pod's own card folder, .q2: never a card app's id.
const Pod = "q2"

var idRe = regexp.MustCompile(`^[a-z0-9-]{1,15}$`)

// ValidID reports whether id can be a card app's: Q2 Pod's rule, less its own folder.
func ValidID(id string) bool { return idRe.MatchString(id) && id != Pod }

// Dirs returns the two folders the app id may be installed in, the relocated one first, as Q2 Pod
// looks for it.
func Dirs(card, id string) [2]string {
	return [2]string{filepath.Join(card, Apps, id), filepath.Join(card, "."+id)}
}

// Each calls fn with the id and folder of every app folder on the card with a valid id: those in
// .q2/apps first, so with an app in both places the relocated one is seen first.
func Each(card string, fn func(id, dir string)) {
	apps := filepath.Join(card, Apps)
	if des, err := os.ReadDir(apps); err == nil {
		for _, de := range des {
			if ValidID(de.Name()) {
				fn(de.Name(), filepath.Join(apps, de.Name()))
			}
		}
	}
	if des, err := os.ReadDir(card); err == nil {
		for _, de := range des {
			if id, ok := strings.CutPrefix(de.Name(), "."); ok && ValidID(id) {
				fn(id, filepath.Join(card, de.Name()))
			}
		}
	}
}
