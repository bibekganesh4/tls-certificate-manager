from PyInstaller.utils.hooks import collect_data_files

datas = collect_data_files('rmqtt_tls_manager')
a = Analysis(['launcher.py'], pathex=['../src'], binaries=[], datas=datas,
             hiddenimports=['PySide6.QtCore','PySide6.QtGui','PySide6.QtWidgets'], hookspath=[],
             runtime_hooks=[], excludes=[], noarchive=False)
pyz = PYZ(a.pure)
exe = EXE(pyz,a.scripts,a.binaries,a.datas,[],name='rmqtt-tls-manager',debug=False,
          bootloader_ignore_signals=False,strip=False,upx=True,console=False)
