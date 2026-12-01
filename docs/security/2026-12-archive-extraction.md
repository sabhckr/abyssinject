# Archive extraction relied on the host filesystem for two checks

**Date:** 1 December 2026 · **Severity:** Low · **Fixed in:** `f0710e1` · **Affected:** `c3dd96e`

Found with AI assistance (Claude) while adding CI. Both issues were confirmed by tests that failed
on Linux before the fix.

## Summary

AbyssInject unpacks untrusted archives, such as a target's source code for white-box analysis,
through `abyssinject.core.safe_fs.safe_extract`. The test suite had already caught two hostile
cases, but on macOS those tests passed only because the operating system refused the archives,
not the code. The first Linux CI run failed both tests:

```
FAILED tests/security/test_archives_and_filenames.py::test_unicode_normalization_collisions_are_refused
FAILED tests/security/test_resource_limits.py::test_deep_directory_names_are_refused
```

## 1. Unicode look-alike names were not treated as duplicates

Duplicate detection compared `str(member).casefold()`. Case folding does not normalise Unicode,
so the NFC (`café.py`) and NFD (`café.py`) spellings of `café.py` produced different
keys.

- **macOS:** APFS normalises file names, so writing the second file collided with the first and
  extraction was refused, but only by accident.
- **Linux:** both files were extracted side by side. They display identically, so a source
  archive could carry two "same" files and one of them could be analysed or reported in place of
  the other.

**Fix:** a canonical caseless key, `NFD(casefold(NFD(name)))`, in `member_collision_key()`, used
for both ZIP and TAR.

## 2. No limit on member depth or total path length

A TAR member named `d/d/…/d/f.py` with 2,000 levels is about 4 KiB long.

- **macOS:** the path is longer than the ~1 KiB `PATH_MAX`, so the write failed and was refused.
- **Linux:** it is shorter than the 4 KiB `PATH_MAX`, so 2,000 nested directories were created.

The existing member-count and size limits still applied, so the cost was bounded. The point is
that the result depended on the host.

**Fix:** `safe_member_path()` now refuses members deeper than 64 levels or longer than 1 KiB
(UTF-8) with `archive member path too deep or too long`.

## Tests

The two original tests now pass on Linux CI. Two new tests check the same rules without touching
the filesystem, so they cannot pass by accident:

- `test_collision_key_does_not_depend_on_the_filesystem`
- `test_depth_and_length_limits_do_not_depend_on_the_filesystem`

Full suite after the fix: 1,027 passed, 3 expected failures (documented analysis limitations).
ruff and mypy are clean, and the Go tests pass.

## Lesson

A security test that passes is only evidence for the platform it ran on. Tests for path-safety
code should check the code's own decision, not whether the operating system happened to refuse the
write. Running CI on a second OS is what showed the difference here.
