import frida, sys, time

JS = r"""
function hexdump_ptr(p){ try{ return p.toString(); }catch(e){ return "?"; } }
send({t:"pid", v:Process.id});
var art = Process.findModuleByName("libart.so");
send({t:"art", v: art? art.base.toString():"none"});
var cands = [
 "_ZN3art3JNI15RegisterNativesEP7_JNIEnvP7_jclassPK15JNINativeMethodi",
 "_ZN3art3JNI15RegisterNativesEP7_JNIEnvP7_jclassPK15JNINativeMethodj",
 "_ZN3art3JNI15RegisterNativesEP7_JNIEnvP7_jclassPK15JNINativeMethodm"
];
for (var i=0;i<cands.length;i++){
  try{ var a=Module.findExportByName("libart.so",cands[i]); send({t:"sym",n:cands[i],v:a?a.toString():"null"});}catch(e){send({t:"sym",n:cands[i],v:"err"});}
}
var inc = Process.findModuleByName("libIncite.so");
send({t:"incite", v: inc? inc.base.toString():"none", size: inc?inc.size:0});
"""

def on_message(m, d):
    print(m, flush=True)

pid = None
if len(sys.argv) > 1 and sys.argv[1].isdigit():
    pid = int(sys.argv[1])
dev = frida.get_usb_device(timeout=10)
if pid is None:
    pid = dev.spawn(["cn.soulapp.android"])
    print("spawned", pid, flush=True)
s = dev.attach(pid)
sc = s.create_script(JS)
sc.on("message", on_message)
sc.load()
time.sleep(1.5)
if "--resume" in sys.argv:
    dev.resume(pid)
    time.sleep(6)
    try:
        print("modules:", flush=True)
        for m in s.list_modules():
            if "soul" in m.name or "Incite" in m.name or "GTNet" in m.name:
                print(m.name, hex(m.base), hex(m.size), flush=True)
    except Exception as e:
        print("err", e)
    dev.kill(pid)
s.detach()
