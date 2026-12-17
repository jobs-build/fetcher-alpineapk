# jobs-build/fetcher-alpineapk

The JOBS `alpineapk` import fetcher, built offline by `BUILD.jobs`.
Source of truth: github.com/draganm/jobs/fetchers/alpineapk.

It fetches one pinned `.apk` and lays out its files. Params: `branch`, `repo`,
`arch`, `name`, `version`, `sha256`, and optionally `mirrors`, a list of URLs
asked in turn until one has the file with that sha256. Without `mirrors` these
are asked:

1. `https://dl-cdn.alpinelinux.org/alpine`, Alpine's own, which drops a
   version once the index has a newer one;
2. `https://alpinemirror.truescape.fi`, an official mirror that still has such
   versions, without a promise to keep them.
