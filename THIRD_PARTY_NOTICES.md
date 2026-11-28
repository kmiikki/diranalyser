# Third-party components

The source ZIP contains Diranalyser code and documentation. It does not redistribute Python, Qt, plotting libraries, browser components or separate font files. Installed dependencies retain their upstream notices. Report font glyphs may be embedded from the Bitstream Vera fonts distributed with ReportLab. Generated interactive HTML includes Plotly.js from the installed Plotly package and retains the library header. Review those licenses for distribution of generated documents.

The Python standard library supplies traversal, SQLite, IPC and CLI. PySide6/Qt (LGPL/GPL or commercial licensing) supplies the primary GUI. The optional alternative PyQt5 binding is GPL/commercial; consult its distribution and licensing terms before bundling or deploying it. Matplotlib (PSF-based license) renders charts, ReportLab (BSD) writes PDF, Plotly.py and Plotly.js (MIT) provide interactive HTML, Jinja (BSD) templates HTML and openpyxl (MIT) writes spreadsheets. The optional ldap3 (LGPL) adapter uses the installed system Kerberos infrastructure. pypdf and psutil are validation tools. Consult the notices in the installed versions for authoritative terms.

The project maintainer has not selected a Diranalyser redistribution license. Source licensing is a publication gate.
