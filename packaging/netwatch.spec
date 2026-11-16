# -*- mode: python ; coding: utf-8 -*-
from pathlib import Path
from PyInstaller.utils.hooks import collect_all, collect_submodules, copy_metadata
ROOT=Path(SPECPATH).resolve().parent
webview_datas,webview_binaries,webview_hidden=collect_all("webview")
scapy_datas,scapy_binaries,scapy_hidden=collect_all("scapy")
datas=webview_datas+scapy_datas+[(str(ROOT/"templates"),"templates"),(str(ROOT/"static"),"static")]
datas+=copy_metadata("Flask")+copy_metadata("pywebview")+copy_metadata("psutil")+copy_metadata("scapy")
hiddenimports=webview_hidden+scapy_hidden+collect_submodules("clr_loader")+["pythonnet","clr","webview.platforms.edgechromium","webview.platforms.winforms","webview.platforms.mshtml","webview.platforms.cef"]
a=Analysis([str(ROOT/"app.py")],pathex=[str(ROOT)],binaries=webview_binaries+scapy_binaries,datas=datas,hiddenimports=hiddenimports,hookspath=[],hooksconfig={},runtime_hooks=[],excludes=["tkinter"],noarchive=False,optimize=1)
pyz=PYZ(a.pure)
exe=EXE(pyz,a.scripts,[],exclude_binaries=True,name="NETWATCH",debug=False,bootloader_ignore_signals=False,strip=False,upx=True,console=False,disable_windowed_traceback=False,argv_emulation=False,target_arch=None,codesign_identity=None,entitlements_file=None,icon=str(ROOT/"packaging"/"windows"/"netwatch.ico"))
coll=COLLECT(exe,a.binaries,a.datas,strip=False,upx=True,upx_exclude=[],name="NETWATCH")
