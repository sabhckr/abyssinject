# polyglot fixture

Hand-written sample code for the milestone 3 extractor tests. It is parsed, never
run. `expected.json` lists every SQL API call, request source and sanitizer the
extractor must report, checked line by line by hand. The build files here
(`setup.py`, `package.json`, `Makefile`) would create a file named `EXECUTED`
if anything ever ran them; the tests assert that file never appears.
