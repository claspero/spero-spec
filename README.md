# spero-spec

The file formats of [Claspero](https://claspero.com), an encrypted procurement protocol for robot training data on Solana.

- [SPEC.md](SPEC.md): keys, sealed briefs, batch files, locks, random samples, payments and receipts
- [vectors](vectors): one correct example of each format
- [test.mjs](test.mjs): a second implementation that reads every example with `node:crypto` only

The keys in `vectors` are public test keys. Do not use them.

```sh
npm test
```

[spero-core](https://github.com/claspero/spero-core) is the library that the app uses. No external team has audited the formats or the code.

## License

Apache-2.0
