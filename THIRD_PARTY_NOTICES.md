# Third-party components

The portable ZIP contains Diranalyser source and documentation, including synthetic examples. Its four example PDFs embed Bitstream Vera Sans Roman and Bold font subsets from ReportLab. The notice below applies to those embedded fonts and to historical revisions of the example PDFs in the repository. The ZIP does not bundle third-party source code, dependency runtimes, standalone font files or Plotly.js. Generated interactive HTML includes Plotly.js from the installed Plotly package and retains the library header. Installed dependencies and embedded third-party material retain their own licenses.

The Python standard library supplies traversal, SQLite, IPC and CLI. PySide6/Qt (LGPL/GPL or commercial licensing) supplies the primary GUI. The optional alternative PyQt5 binding is GPL/commercial; consult its distribution and licensing terms before bundling or deploying it. Matplotlib (PSF-based license) renders charts, ReportLab (BSD) writes PDF, Plotly.py and Plotly.js (MIT) provide interactive HTML, Jinja (BSD) templates HTML and openpyxl (MIT) writes spreadsheets. The optional ldap3 (LGPL) adapter uses the installed system Kerberos infrastructure. pypdf and psutil are validation tools. Consult the notices in the installed versions for authoritative terms.

Diranalyser is distributed under the [MIT License](LICENSE), SPDX identifier `MIT`.

## Bitstream Vera font notice

Copyright (c) 2003 by Bitstream, Inc. All Rights Reserved. Bitstream
Vera is a trademark of Bitstream, Inc.

Permission is hereby granted, free of charge, to any person obtaining
a copy of the fonts accompanying this license ("Fonts") and associated
documentation files (the "Font Software"), to reproduce and distribute
the Font Software, including without limitation the rights to use,
copy, merge, publish, distribute, and/or sell copies of the Font
Software, and to permit persons to whom the Font Software is furnished
to do so, subject to the following conditions:

The above copyright and trademark notices and this permission notice
shall be included in all copies of one or more of the Font Software
typefaces.

The Font Software may be modified, altered, or added to, and in
particular the designs of glyphs or characters in the Fonts may be
modified and additional glyphs or characters may be added to the
Fonts, only if the fonts are renamed to names not containing either
the words "Bitstream" or the word "Vera".

This License becomes null and void to the extent applicable to Fonts
or Font Software that has been modified and is distributed under the
"Bitstream Vera" names.

The Font Software may be sold as part of a larger software package but
no copy of one or more of the Font Software typefaces may be sold by
itself.

THE FONT SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT
OF COPYRIGHT, PATENT, TRADEMARK, OR OTHER RIGHT. IN NO EVENT SHALL
BITSTREAM OR THE GNOME FOUNDATION BE LIABLE FOR ANY CLAIM, DAMAGES OR
OTHER LIABILITY, INCLUDING ANY GENERAL, SPECIAL, INDIRECT, INCIDENTAL,
OR CONSEQUENTIAL DAMAGES, WHETHER IN AN ACTION OF CONTRACT, TORT OR
OTHERWISE, ARISING FROM, OUT OF THE USE OR INABILITY TO USE THE FONT
SOFTWARE OR FROM OTHER DEALINGS IN THE FONT SOFTWARE.

Except as contained in this notice, the names of Gnome, the Gnome
Foundation, and Bitstream Inc., shall not be used in advertising or
otherwise to promote the sale, use or other dealings in this Font
Software without prior written authorization from the Gnome Foundation
or Bitstream Inc., respectively. For further information, contact:
fonts at gnome dot org.
