# Package intel

Licenses, versions and known vulnerabilities of open source packages, from deps.dev and OSV.

Tools: `depsdev_get_package`, `depsdev_get_version`, `osv_get_advisory`.

## Set up

```sh
packs/install.sh package-intel my-collar
collar call --config my-collar/collar.json depsdev_get_version '{"system":"pypi","package":"requests","version":"2.31.0"}'
```

No account and no key.

## Good to know

- `depsdev_get_version` lists advisory IDs. `osv_get_advisory` explains each one and names the fixed versions.
- Names with a slash, such as `@types/node` or most Go modules, do not fit one URL segment and are refused.
