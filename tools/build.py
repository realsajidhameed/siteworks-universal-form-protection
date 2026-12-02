#!/usr/bin/env python3
from pathlib import Path
import zipfile, re, sys, hashlib, json
root=Path(__file__).resolve().parent.parent
slug='siteworks-universal-form-protection'; plugin=root/slug
main=(plugin/(slug+'.php')).read_text()
version=re.search(r'^ \* Version: (\d+\.\d+\.\d+)$',main,re.M).group(1)
if len(sys.argv)>1 and sys.argv[1]!='v'+version: raise SystemExit('Tag does not match plugin version')
if f"define('SWUFP_VERSION', '{version}')" not in main: raise SystemExit('Runtime version mismatch')
out=root/'dist';out.mkdir(exist_ok=True);archive=out/(slug+'.zip')
with zipfile.ZipFile(archive,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
    for p in sorted(plugin.rglob('*')):
        if p.is_file():
            if p.is_symlink(): raise SystemExit('Symlink rejected')
            entry=zipfile.ZipInfo(p.relative_to(root).as_posix(),(2026,1,1,0,0,0));entry.compress_type=zipfile.ZIP_DEFLATED;entry.external_attr=0o100644<<16
            z.writestr(entry,p.read_bytes(),compresslevel=9)
sha=hashlib.sha256(archive.read_bytes()).hexdigest();(out/'SHA256SUMS.txt').write_text(f'{sha}  {archive.name}\n')
config=(plugin/'includes/config.php').read_text();repo=re.search(r"const RELEASE_REPOSITORY = '([^']+)';",config).group(1)
manifest={'repository':repo,'slug':slug,'tag':'v'+version,'version':version,'filename':archive.name,'sha256':sha,'requires_php':'8.2','requires_wp':'6.5'}
(out/'release-manifest.json').write_text(json.dumps(manifest,separators=(',',':'))+'\n');print(archive,sha)
