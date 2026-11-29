# Diranalyser v0.9.5

This development record describes the v0.9.5 portable toolkit for directory analysis, storage management and evidence-based decision support. The maintainer accepted v0.9.5 on Linux.

## Highlights

- Explore large directory trees using bounded metadata collection, interactive navigation and linear or logarithmic storage charts.
- Inspect observed ownership, native permissions and ACLs. Optionally use scoped AD/LDAP account enrichment.
- Review inactivity and lifecycle criteria, and check path compatibility before a migration.
- Export Executive, Standard, Technical and Performance reports with verifiable evidence.
- Open the built-in guide offline. Use the desktop, interactive CLI or batch CLI from one source distribution.

The Compact chart’s upper bound is the largest displayed value on both Linear and Log10 scales. The maintainer accepted both modes on Linux.

## Verify the archived portable build

Use the locally preserved `diranalyser-0.9.5.zip` and `diranalyser-0.9.5.zip.sha256`. On Linux, run:

```sh
sha256sum -c diranalyser-0.9.5.zip.sha256
unzip diranalyser-0.9.5.zip -d diranalyser-0.9.5
cd diranalyser-0.9.5
python diranalyser.py doctor
python diranalyser.py
```

Use Python 3.14 or later and an installed compatible Qt binding for the GUI. See the [operating guide](https://github.com/kmiikki/diranalyser/blob/main/docs/guide.md) for platform-specific startup.

## Verification and known limits

On Linux, 131 automated tests passed and the native Windows test was skipped. Native Windows and NTFS ACLs, Raspberry Pi, SMB/UNC shares, real AD/LDAP services and enforced server quotas still require platform or provider acceptance. Local offline Chromium coverage used synthetic reports. Broader offline HTML browser acceptance remains open.

Check coverage and errors before interpreting zero values for wholly unreadable directories. Focused branch observations may have different coverage and times from the original scan. Logical bytes are a storage observation and do not establish physical reclamation.

See [acceptance and open tests](https://github.com/kmiikki/diranalyser/blob/main/docs/acceptance.md). Diranalyser is distributed under the [MIT License](https://github.com/kmiikki/diranalyser/blob/main/LICENSE).
