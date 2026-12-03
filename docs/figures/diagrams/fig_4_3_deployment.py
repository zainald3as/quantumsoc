F="Times New Roman, Liberation Serif, serif"
NAVY="#1F3A5F"
out=[]
def rect(x,y,w,h,fill="#fff",stroke=NAVY,sw=2,dash=None,rx=6):
    d=f' stroke-dasharray="{dash}"' if dash else ''
    out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{d}/>')
def text(x,y,s,size=20,fill="#000",anchor="middle",weight="normal"):
    lines=s.split("\n")
    for i,l in enumerate(lines):
        out.append(f'<text x="{x}" y="{y+i*size*1.25}" font-family="{F}" font-size="{size}" fill="{fill}" text-anchor="{anchor}" font-weight="{weight}">{l}</text>')
def box(x,y,w,h,s,fill="#fff",stroke=NAVY,size=19,title=None):
    rect(x,y,w,h,fill,stroke)
    n=s.count("\n")+1+(1 if title else 0)
    cy=y+h/2-(n-1)*size*1.25/2+size*0.35
    if title:
        text(x+w/2,cy,title,size,weight="bold"); cy+=size*1.25
    text(x+w/2,cy,s,size)
def zone(x,y,w,h,label,stroke,fill):
    rect(x,y,w,h,fill,stroke,1.5,rx=8)
    text(x+14,y+28,label,20,stroke,anchor="start",weight="bold")
def arrow(x1,y1,x2,y2,col="#333",dash=None,label=None,lx=None,ly=None,sw=2):
    d=f' stroke-dasharray="{dash}"' if dash else ''
    mk="arrP" if col=="#5E35B1" else ("arrG" if col=="#2E7D32" else ("arrR" if col=="#C62828" else "arr"))
    out.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{col}" stroke-width="{sw}"{d} marker-end="url(#{mk})"/>')
    if label:
        lx=lx if lx is not None else (x1+x2)/2; ly=ly if ly is not None else (y1+y2)/2
        w=len(label)*8.6+12
        out.append(f'<rect x="{lx-w/2}" y="{ly-15}" width="{w}" height="24" fill="#fff" opacity="0.95"/>')
        text(lx,ly+3,label,17,col)
def poly(pts,col="#333",dash=None,sw=2,mk=True):
    d=f' stroke-dasharray="{dash}"' if dash else ''
    m=' marker-end="url(#arrP)"' if mk and col=="#5E35B1" else (' marker-end="url(#arrG)"' if mk and col=="#2E7D32" else (' marker-end="url(#arr)"' if mk else ''))
    out.append(f'<polyline points="{" ".join(f"{a},{b}" for a,b in pts)}" fill="none" stroke="{col}" stroke-width="{sw}"{d}{m}/>')

W,H=1700,975
# outer host
rect(10,10,W-20,H-20,"#F7F9FC",NAVY,2.5,rx=10)
text(W/2,44,"Windows 11 laptop  ·  Oracle VirtualBox  ·  host-only network 192.168.56.0/24",22,NAVY,weight="bold")
box(60,70,330,90,"192.168.56.1\nbrowser (dashboard) · OpenSSL 3.5 client",title="Windows host")
box(1310,70,330,90,"192.168.56.101\nexternal attacker (A1–A10, SSH)",fill="#FDECEA",stroke="#C62828",title="Kali Linux VM")
# VM
rect(40,200,W-80,H-230,"#FFFFFF",NAVY,2,dash="8 5",rx=10)
text(W/2,232,"Ubuntu VM  qsoc-server  (Vagrant, Docker)  ·  192.168.56.10",21,NAVY,weight="bold")
# firewall bar
box(70,255,1170,80,"DNAT TCP 4433–4440, 2222–2223  ·  inter-segment routing  ·  default deny",fill="#FFF4D6",stroke="#C9A227",title="Edge firewall  (iptables, DOCKER-USER chain)")
box(1290,255,340,80,"10.10.4.1:9999  ·  runs on the VM",fill="#E3F1E6",stroke="#2E7D32",title="SOAR-lite service")
# zones
zy,zh=395,470
zs=[(70,330,"qsoc-internet  10.10.1.0/24","#C62828","#FFF7F6"),
    (420,410,"qsoc-dmz  10.10.2.0/24",NAVY,"#F4F8FD"),
    (850,390,"qsoc-internal  10.10.3.0/24","#555555","#FAFAFA"),
    (1260,370,"qsoc-soc  10.10.4.0/24","#2E7D32","#F3FAF4")]
for x,w,l,s,f in zs: zone(x,zy,w,zh,l,s,f)
# internet
box(100,470,270,90,"10.10.1.66\nscripted attacks",fill="#FDECEA",stroke="#C62828",title="attacker")
# dmz
box(445,450,360,130,"10.10.2.10\nOpenSSL 3.3 + oqs-provider\nTLS 4433–4438  ·  SSH 2222–2223",fill="#E8F1FB",title="testbed (TLS / SSH servers)")
box(445,605,360,70,"PQC web server (shares 10.10.2.10)",fill="#E8F1FB",title="nginx-pqc")
box(445,700,360,110,"Zeek (QSOC::PQC_Downgrade)\nSuricata (SID 1000001–5) · pcap\nshare the testbed interface",fill="#EDE7F6",stroke="#5E35B1",title="DMZ sensors")
# internal
box(875,450,340,90,"10.10.3.20–22\nbenign personas (office, legacy)",title="client · client2 · client3")
box(875,565,340,90,"10.10.3.50–51\nTLS-inspecting proxies (A7)",title="squid-old · squid-new")
box(875,700,340,110,"monitors the internal bridge",fill="#EDE7F6",stroke="#5E35B1",title="Zeek internal sensor")
# soc
box(1285,450,320,110,"10.10.4.20\nWeb UI :8000  ·  index=qsoc\nQSOC-01 … QSOC-12 alerts",fill="#E3F1E6",stroke="#2E7D32",title="Splunk Enterprise")
box(1285,700,320,110,"10.10.4.30\nzeek, suricata, soar, case logs",fill="#E3F1E6",stroke="#2E7D32",title="Universal Forwarder")
# arrows host -> fw
arrow(225,160,225,253,label="TLS :4436",lx=225,ly=205)
arrow(1475,160,1100,253,col="#C62828",label="TLS / SSH attacks",lx=1290,ly=180)
# zones up to fw
arrow(345,468,345,337,col="#C62828")
arrow(765,337,765,448)
arrow(1175,448,1175,337)
text(625,420,"",1)
# log bus dashed purple
poly([(805,755),(840,755),(840,843),(1250,843),(1250,770),(1283,770)],col="#5E35B1",dash="7 5")
poly([(1045,810),(1045,843)],col="#5E35B1",dash="7 5",mk=False)
out.append(f'<rect x="1000" y="831" width="160" height="24" fill="#FAFAFA"/>')
text(1080,848,"logs (JSON files)",17,"#5E35B1")
# uf -> splunk
arrow(1445,698,1445,562,col="#2E7D32",label=":9997",lx=1445,ly=630)
# splunk -> soar webhook
arrow(1545,448,1545,337,col="#2E7D32",label="webhook",lx=1545,ly=368)
# soar -> fw
arrow(1288,295,1243,295,col="#2E7D32")
text(1265,285,"DROP",15,"#2E7D32")
# soar -> uf (actions)
poly([(1630,300),(1655,300),(1655,755),(1607,755)],col="#5E35B1",dash="7 5")
out.append(f'<rect x="1640" y="510" width="30" height="110" fill="#FFFFFF"/>')
out.append(f'<text x="1660" y="565" font-family="{F}" font-size="17" fill="#5E35B1" text-anchor="middle" transform="rotate(90 1660 565)">actions, cases</text>')
# dashboard
poly([(390,115),(1700-60,115)],col="#2E7D32",mk=False,sw=0)
# legend
ly=895
items=[("#FFF4D6","#C9A227","Firewall"),("#E8F1FB",NAVY,"PQC servers"),("#EDE7F6","#5E35B1","Sensors"),("#E3F1E6","#2E7D32","SOC / response"),("#FDECEA","#C62828","Attacker"),("#fff",NAVY,"Benign hosts")]
x=80
text(x,ly+18,"Legend:",18,anchor="start",weight="bold"); x+=90
for f,s,l in items:
    rect(x,ly,26,22,f,s,2,rx=3); text(x+34,ly+17,l,18,anchor="start"); x+=34+len(l)*9+40
out_line=f'<line x1="{x}" y1="{ly+11}" x2="{x+40}" y2="{ly+11}" stroke="#5E35B1" stroke-width="2" stroke-dasharray="7 5"/>'
out.append(out_line); text(x+48,ly+17,"log flow",18,anchor="start")
defs='''<defs>'''+''.join(f'<marker id="{i}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{c}"/></marker>' for i,c in [("arr","#333"),("arrP","#5E35B1"),("arrG","#2E7D32"),("arrR","#C62828")])+'</defs>'
svg=f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}"><rect width="100%" height="100%" fill="#fff"/>{defs}{"".join(out)}</svg>'
open("dep.svg","w").write(svg)
