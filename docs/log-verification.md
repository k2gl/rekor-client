# Recording and checking transparency log entries

Choose the Rekor API version and endpoint together from your trusted signing
configuration. Keep the log identity and public key from the corresponding
trusted root available to the verifier.

For a hashedrekord submission, retain the returned transparency log entry with
the artifact signature. For DSSE, the digest and signature refer to the
pre-authentication encoding (PAE).

When handling an existing Rekor entry after a retry:

- The v1 submission client follows the duplicate response's `Location` to read
  the existing entry.
- With v2, the client reports the duplicate's log index. Use `LogReader::entry()`
  to retrieve the entry and proof from the tiled log with the trusted log key.

A v2 log entry needs an independent trusted timestamp for time-based signing
policies. Include an RFC 3161 timestamp when constructing a Sigstore bundle.

Verify the resulting bundle against the original artifact and trusted signing
identity using [k2gl/sigstore-verify](https://github.com/k2gl/sigstore-verify).
See [reading the log](../README.md#reading-the-log) for the `LogReader` setup.
