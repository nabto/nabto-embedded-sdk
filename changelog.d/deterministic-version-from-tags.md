### Bug fixes
 * The version a build derives from git is now the same whichever order git
   lists the tags of the commit in. When several `v*` tags point at the built
   commit, a final release (`v5.3.0`) is preferred over pre-releases
   (`v5.3.0-alpha.0`), and among several the highest version is used. Tags
   which do not start with `v` and a digit are ignored; before, any tag was
   used, with its first character removed.
