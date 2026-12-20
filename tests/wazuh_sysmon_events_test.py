# Runs on monitor-vm as root. Feeds sample Sysmon events to wazuh-logtest and checks rules 100373-100376 and 100400-100447.
# Logtest reads rules from disk, so the running engine is not affected and nothing is pushed. Rule 60000 is briefly
# pointed at the json decoder and always restored: do not restart wazuh-manager while this runs.
import json, os, re, shutil, subprocess, sys
B = '/var/ossec/ruleset/rules/0575-win-base_rules.xml'
D = '\\\\'                                   # events hold doubled backslashes


def P(path):
    return path.replace('\\', D)


def run(eid, severity='INFORMATION', **e):
    w = {'system': {'providerName': 'Microsoft-Windows-Sysmon', 'eventID': str(eid), 'severityValue': severity,
                    'channel': 'Microsoft-Windows-Sysmon/Operational', 'computer': 'WorkStation'}, 'eventdata': e}
    p = subprocess.run(['/var/ossec/bin/wazuh-logtest'], input=json.dumps({'win': w}) + '\n', capture_output=True,
                       text=True, timeout=60)
    m = re.search(r"id: '(\d+)'\s+level: '(\d+)'", p.stdout + p.stderr)
    return (m.group(1), int(m.group(2))) if m else ('none', 0)


PS = P(r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe')
EVIL = P(r'C:\Users\alice\AppData\Roaming\evil.exe')
S32 = lambda n: P('C:\\Windows\\System32\\' + n)
VS = P(r'C:\Program Files (x86)\Microsoft Visual Studio\Installer\resources\app\ServiceHub\Services\Microsoft.VisualStudio.Setup.Service\BackgroundDownload.exe')
TMP = P('C:\\Users\\alice\\AppData\\Local\\Temp\\')
AZ = P(r'C:\Program Files\Autodesk\AdODIS\V1\Setup\7za.exe')
VSTMP = TMP + P(r'54lbhw5x.tje\resources\app\ServiceHub\Services\Microsoft.VisualStudio.Setup.Service\BackgroundDownload.exe')
UNGAC = TMP + P(r'qbjsmpwg\Microsoft.Build.UnGAC.5B94AE22A0863C80AF52\Microsoft.Build.UnGAC.exe')
G = '{CC46AD7F-5075-3702-B2BF-CFCC5AB8468B}'
drop = lambda image, rel: (11, dict(image=image, targetFilename=TMP + P(rel)))
net = lambda image, ip, port='443': (3, dict(image=image, protocol='tcp', sourceIp='192.168.1.198', destinationIp=ip, destinationPort=port))
drv = lambda signed, status: (6, dict(imageLoaded=S32(r'drivers\x.sys'), signed=signed, signature='X', signatureStatus=status))
sdb = lambda **k: (1, dict(dict(image=S32('sdbinst.exe'), originalFileName='sdbinst.exe', commandLine=S32('sdbinst.exe') + ' -m -bg', integrityLevel='System',
                                parentImage=S32('svchost.exe'), user=P(r'NT AUTHORITY\SYSTEM'),
                                parentCommandLine=S32('svchost.exe') + ' -k LocalSystemNetworkRestricted -p -s PcaSvc'), **k))
CASES = [   # name, event, expected rule ids
    ('user program online', net(EVIL, '203.0.113.9'), '100400 3'),
    ('powershell online', net(PS, '203.0.113.9'), '100403 3'),
    ('powershell on port 4444', net(PS, '203.0.113.9', '4444'), '100402 12'),
    ('powershell LDAP (stock)', net(PS, '192.168.1.5', '389'), '92103 6'),
    ('remote desktop connection', net(S32('mstsc.exe'), '192.168.1.5', '3389'), '100403 3'),
    ('file sharing (stock rule)', net(EVIL, '192.168.1.5', '445'), '92105 3|100400 3'),
    ('mshta online', net(S32('mshta.exe'), '203.0.113.9'), '100401 12'),
    ('certutil online, IPv6', net(S32('certutil.exe'), '2606:4700:0:0:0:0:0:1'), '100401 12'),
    ('certutil at home only', net(S32('certutil.exe'), '192.168.1.5'), '100400 3'),
    ('certutil to 172.16 private', net(S32('certutil.exe'), '172.20.0.5'), '100400 3'),
    ('certutil to 172.64 public', net(S32('certutil.exe'), '172.64.0.5'), '100401 12'),
    ('port 4444', net(EVIL, '192.168.1.5', '4444'), '100402 12'),
    ('signed driver', drv('true', 'Valid'), '100410 3'),
    ('unsigned driver', drv('false', 'Unavailable'), '100411 12'),
    ('revoked driver', drv('true', 'Revoked'), '100412 12'),
    ('code into notepad', (8, dict(sourceImage=EVIL, targetImage=S32('notepad.exe'))), '100415 10'),
    ('code into svchost', (8, dict(sourceImage=EVIL, targetImage=S32('svchost.exe'))), '100415 10'),
    ('code into lsass (stock)', (8, dict(sourceImage=EVIL, targetImage=S32('lsass.exe'))), '92403 12'),
    ('download zip', (15, dict(image=EVIL, targetFilename=P(r'C:\Users\alice\Downloads\a.zip:Zone.Identifier'))), '100420 3'),
    ('download hta', (15, dict(image=EVIL, targetFilename=P(r'C:\Users\alice\Downloads\a.hta:Zone.Identifier'))), '100421 10'),
    ('download json is ordinary', (15, dict(image=EVIL, targetFilename=P(r'C:\Users\alice\Downloads\a.json:Zone.Identifier'))), '100420 3'),
    ('watched pipe', (18, dict(image=EVIL, pipeName=P(r'\svcctl'))), '100425 3'),
    ('hacking pipe', (17, dict(image=EVIL, pipeName=P(r'\postex_ab12'))), '100426 12'),
    ('hacking pipe 2', (18, dict(image=EVIL, pipeName='MSSE-1234-server')), '100426 12'),
    ('WMI filter', (19, dict(operation='Created', name='x')), '100430 10'),
    ('WMI binding', (21, dict(operation='Created')), '100430 10'),
    ('WMI command consumer (stock)', (20, dict(type='Command Line', destination='x.exe')), '89501 12'),
    ('dns powershell', (22, dict(image=PS, queryName='example.com')), '100435 3'),
    ('dns mshta', (22, dict(image=S32('mshta.exe'), queryName='example.com')), '100436 10'),
    ('dns browser stays hidden', (22, dict(image=P(r'C:\Program Files\Mozilla Firefox\firefox.exe'), queryName='example.com')), '61650 0'),
    ('backdated exe', (2, dict(image=EVIL, targetFilename=EVIL)), '100440 5'),
    ('backdated tmp stays hidden', (2, dict(image=EVIL, targetFilename=TMP + 'a.tmp')), '61604 0'),
    ('sysmon settings changed', (16, dict(configuration='x')), '100445 12'),
    ('sysmon stopped', (4, dict(state='Stopped')), '100446 10'),
    ('sysmon started stays hidden', (4, dict(state='Started')), '61606 0'),
    ('sysmon error', (255, dict(description='x')), '100447 5'),
    ('VS updater dll', (11, dict(image=VS, targetFilename=TMP + P(r'anv54bbs.2lj\resources\a.dll'))), '100373 3'),
    ('VS updater into another folder', (11, dict(image=VS, targetFilename=TMP + 'payload.exe')), '92213 15'),
    ('same name, wrong folder', (11, dict(image=TMP + 'BackgroundDownload.exe', targetFilename=TMP + P(r'anv54bbs.2lj\a.dll'))), '92213 15'),
    ('other program, VS-style folder', (11, dict(image=EVIL, targetFilename=TMP + P(r'anv54bbs.2lj\a.dll'))), '92213 15'),
    ('VS updater Temp copy, UnGAC tool', (11, dict(image=VSTMP, targetFilename=UNGAC)), '100376 3'),
    ('VS updater, UnGAC tool', (11, dict(image=VS, targetFilename=UNGAC)), '100376 3'),
    ('VS Temp copy, other file', drop(VSTMP, r'qbjsmpwg\payload.exe'), '92213 15'),
    ('VS Temp copy, other file beside UnGAC', drop(VSTMP, r'qbjsmpwg\Microsoft.Build.UnGAC.5B94AE22A0863C80AF52\evil.exe'), '92213 15'),
    ('other program, UnGAC name', (11, dict(image=EVIL, targetFilename=UNGAC)), '92213 15'),
    ('Autodesk installer', drop(AZ, r'odis_download_dest\7CD87A4A-3177-3C72-901C-8FE72FD87EFD\ODIS\AdODIS-installer.exe'), '100375 3'),
    ('Autodesk licensing support', drop(AZ, r'ce87-f6a7-641d-9a62\{33A19158-8A80-346C-B819-6C547EB3DA68}\x86\Licensing\AdskLicensingUpdateSupport.exe'), '100375 3'),
    ('Autodesk custom action', drop(AZ, G + r'\x64\AdpSdk\InstallCustomAction.exe'), '100375 3'),
    ('Autodesk custom action 2', drop(AZ, G + r'\x64\AASdk\InstallCustomAction.exe'), '100375 3'),
    ('Autodesk licensing installer', drop(AZ, G + r'\x86\Licensing\AdskLicensing-installer.exe'), '100375 3'),
    ('Autodesk unpacker, other file', drop(AZ, r'payload.exe'), '92213 15'),
    ('Autodesk unpacker, other name', drop(AZ, G + r'\x64\AdpSdk\evil.exe'), '92213 15'),
    ('7za from Temp', drop(TMP + '7za.exe', r'odis_download_dest\7CD87A4A-3177-3C72-901C-8FE72FD87EFD\ODIS\AdODIS-installer.exe'), '92213 15'),
    ('compatibility task', sdb(), '100374 3'),
    ('compatibility tool installing a file', sdb(commandLine=S32('sdbinst.exe') + ' -q ' + TMP + 'x.sdb'), '92058 12'),
    ('compatibility tool, wrong parent', sdb(parentImage=EVIL), '92058 12'),
    ('compatibility tool, other service', sdb(parentCommandLine=S32('svchost.exe') + ' -k netsvcs -s X'), '92058 12'),
    ('compatibility tool, not system', sdb(integrityLevel='High'), '92058 12'),
    ('compatibility tool, wrong folder', sdb(image=TMP + 'sdbinst.exe'), '92058 12'),
]
bak = '/root/60000.bak'
shutil.copy2(B, bak); st = os.stat(B); bad = 0
try:
    t = open(B).read()
    m = re.search(r'<rule id="60000".*?</rule>', t, re.S)
    n = re.sub(r'<category>.*?</category>', '', m.group()).replace('windows_eventchannel', 'json')
    assert n != m.group()
    open(B, 'w').write(t.replace(m.group(), n))
    for name, (eid, e), want in CASES:
        got = '%s %d' % run(eid, **e)
        ok = got in want.split('|'); bad += not ok
        print('ok  ' if ok else 'FAIL', name, '->', got, '' if ok else 'wanted ' + want)
finally:
    shutil.copy2(bak, B); os.chown(B, st.st_uid, st.st_gid)
    print('stock rule file restored:', open(B).read() == open(bak).read()); os.remove(bak)
print(len(CASES) - bad, 'of', len(CASES), 'passed')
sys.exit(1 if bad else 0)
