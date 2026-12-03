A file that cannot be imported as a whole changes nothing: the columns are
checked first, then every row, and each error names all rows that have it.

```
$ pasejo store add --path store --name something
Store 'something' added at '[CWD]/store'

$ pasejo identity add --file some-identity --store something
Identity using file '[CWD]/some-identity' added

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
Recipient for 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' added

$ pasejo import google-csv missing.csv
? 1
Error: Cannot read file at 'missing.csv'

Caused by:
    No such file or directory (os error 2)

$ pasejo import google-csv no-username.csv
? 1
Error: The file has no username column.

$ pasejo import google-csv two-passwords.csv
? 1
Error: The file has more than one password column.

$ pasejo import google-csv no-password.csv
? 1
Error: These rows have no password (lines 2, 4). Nothing was imported.

$ pasejo import google-csv line-break.csv
? 1
Error: These rows have a line break in their name, URL, username or password (lines 2). Nothing was imported.

$ pasejo import google-csv no-name.csv
? 1
Error: These rows have neither a name nor a URL with a host (lines 2). Nothing was imported.

$ pasejo import google-csv not-utf8.csv
? 1
Error: The file is not a readable CSV file.

Caused by:
    CSV parse error: record 1 (line 2, field: 3, byte: 27): invalid utf-8: invalid UTF-8 in field 3 near byte index 0

$ pasejo secret list

```
