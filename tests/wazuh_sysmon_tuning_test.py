# Runs real + altered events through wazuh-logtest. Logtest reads rules from disk per session, so the running
# engine is not affected. Rule 60000 is briefly pointed at the json decoder and always restored.
import json,re,subprocess,shutil,os,copy,sys
R='/var/ossec/etc/rules/golden_dome_sysmon_tuning.xml'; B='/var/ossec/ruleset/rules/0575-win-base_rules.xml'
PC=os.environ.get('GD_PC_AGENT','WORKSTATION')
want={'61618','61632','61634','61638','61640','92213'}; ev=[]
for l in open('/var/ossec/logs/alerts/alerts.json',errors='replace'):
    try: a=json.loads(l)
    except Exception: continue
    if 'BackgroundDownload' in l: continue     # updater flood: covered by wazuh_sysmon_events_test.py
    if a['rule']['id'] in want and a['agent']['name']==PC: ev.append((a['rule']['id'],a['data']['win']))
if not ev or not any(i=='92213' for i,_ in ev):
    sys.exit('Nothing to replay yet: this test re-runs real Sysmon alerts (rules %s) from your PC (agent %r, set GD_PC_AGENT)\n'
             'found in /var/ossec/logs/alerts/alerts.json. Let Sysmon run on that PC for a day, then try again.' % (', '.join(sorted(want)), PC))
def run(w):
    p=subprocess.run(['/var/ossec/bin/wazuh-logtest'],input=json.dumps({'win':w})+'\n',capture_output=True,text=True,timeout=40)
    o=p.stdout+p.stderr; m=re.search(r"id: '(\d+)'\s+level: '(\d+)'",o)
    return (m.group(1),int(m.group(2))) if m else ('none',o[-300:])
if subprocess.run("grep -lE 'id=\"100(36[0-9]|37[0-2])\"' /var/ossec/etc/rules/*.xml | grep -v sysmon_tuning",shell=True,capture_output=True).stdout: sys.exit('ids taken')
bak='/root/60000.bak'; shutil.copy2(B,bak); st=os.stat(B)
try:
    t=open(B).read(); m=re.search(r'<rule id="60000".*?</rule>',t,re.S); print(re.sub(r'\s+',' ',m.group()))
    n=re.sub(r'<category>.*?</category>','',m.group()).replace('windows_eventchannel','json')
    open(B,'w').write(t.replace(m.group(),n))
    have=os.path.exists(R)
    if have: os.rename(R,'/root/tuning.tmp')
    print('baseline without tuning (must equal stock id):',[(i,run(w)) for i,w in (ev[0],next(x for x in ev if x[0]=='92213'))])
    if have: os.rename('/root/tuning.tmp',R)
    seen=set(); print('--- real events')
    for i,w in ev:
        e=w['eventdata']; k=(i,e.get('image'),e.get('parentImage'),re.sub(r'\.tmp\w{6}|_\w{8}\.\w{3}|-s \w+|-k \w+','X',e.get('targetFilename') or e.get('commandLine') or ''))
        if k in seen: continue
        seen.add(k); print(i,'->',run(w),e['image'].split('\\')[-1],(e.get('targetFilename') or e.get('commandLine'))[-70:])
    print('--- fakes (all must stay >=12)')
    def fake(name,i,pick=(),**kw):
        w=copy.deepcopy(next(w for j,w in ev if j==i and all(s in json.dumps(w) for s in pick))); w['eventdata'].update(kw); r=run(w); print('OK ' if isinstance(r[1],int) and r[1]>=12 else 'BAD',r,name)
    D='C:\\\\'
    J=lambda *p:D+'\\\\'.join(p)
    evil=J('Users','alice','AppData','Roaming','evil.exe')
    fake('svchost with a wrong parent','61618',parentImage=evil)
    fake('svchost from a user folder','61618',image=J('Users','Public','svchost.exe'))
    fake('svchost with no -k group','61618',commandLine=J('Windows','System32','svchost.exe'))
    fake('smss wrong parent','61632',parentImage=evil)
    fake('taskhost wrong parent','61634',parentImage=evil)
    fake('dllhost wrong parent','61638',parentImage=evil)
    fake('dllhost with no arguments','61638',commandLine=J('Windows','System32','dllhost.exe'))
    fake('explorer wrong parent','61640',parentImage=evil)
    fake('exe dropped by powershell','92213',targetFilename=J('Users','alice','AppData','Local','Temp','payload.exe'))
    fake('policy-test name written by another program','92213',image=evil,targetFilename=J('Users','alice','AppData','Local','Temp','__PSScriptPolicyTest_abcdefgh.abc.ps1'))
    fake('uv.exe from another folder','92213',image=evil,targetFilename=J('Users','alice','AppData','Local','Temp','.tmpAbCdEf','uv-trampoline-1.exe'))
    fake('powertoys parent, odd command','61640',pick=['PowerToys'],commandLine=J('Windows','explorer.exe')+' '+evil)
    fake('blank-parent svchost with odd arguments','61618',commandLine=J('Windows','System32','svchost.exe')+' -k x -s y http://1.2.3.4')
finally:
    if os.path.exists('/root/tuning.tmp'): os.rename('/root/tuning.tmp',R)
    shutil.copy2(bak,B); os.chown(B,st.st_uid,st.st_gid); print('stock rule file restored:',open(B).read()==open(bak).read()); os.remove(bak)
