package contract

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func contractXrayRepair(t *testing.T, args []string) {
	f := newFixture(t)
	var tool string
	var vision string
	adam := argument(args, 0)
	fixture := argument(args, 1)
	tmp := t.TempDir()
	f.setenv("ADAM_LANG", "en")
	f.setenv("ADAM_LEGACY_SCRIPT", "/nonexistent")
	f.setenv("SVC_INIT_OVERRIDE", "systemd")
	f.setenv("TEST_CALLS", tmp+"/calls")
	f.unsetenv("ADAM_ROOT_PREFIX")
	xr := "/etc/adam-xray"
	f.mkdirAll(tmp+"/bin", xr+"/nodes", xr+"/forward", xr+"/conf.d", "/opt/adam-xray", "/etc/systemd/system")
	f.setenv("PATH", tmp+"/bin:"+os.Getenv("PATH"))
	f.append("/etc/group", "adam-xray:x:28776:\n")
	f.append("/etc/passwd", "adam-xray:x:28776:28776:Xray:/nonexistent:/bin/false\n")
	f.write(xr+"/adam-xray.env", "XRAY_CN_BLOCK=\"0\"\n")
	f.stub("/opt/adam-xray/xray", "xray-repair-xray")
	f.stub(tmp+"/bin/systemctl", "xray-repair-systemctl")
	f.stub(tmp+"/bin/timedatectl", "xray-repair-timedatectl")
	f.stub(tmp+"/bin/ss", "xray-repair-ss")
	f.executable(append([]string{"/opt/adam-xray/xray"}, glob(tmp+"/bin/"+"*")...)...)
	f.write(xr+"/forward/f01.env", "FWD_ID=\"f01\"\nFWD_ENABLED=\"1\"\nFWD_LIP=\"::\"\nFWD_LPORT=\"19001\"\nFWD_RHOST=\"[2001:db8::2]\"\nFWD_RPORT=\"9043\"\nFWD_FOLLOW=\"1\"\n")
	f.write(xr+"/forward/off.env", "FWD_ID=\"off\"\nFWD_ENABLED=\"0\"\n")
	f.write(xr+"/forward/bad.env", "FWD_ID=\"bad\"\nFWD_ENABLED=\"1\"\nFWD_LPORT=\"99999\"\n")
	f.write(xr+"/nodes/vision.env", "N_TYPE=\"vision\"\nN_PORT=\"18443\"\nN_SNI=\"current.example.test\"\n")
	f.write(xr+"/conf.d/10-in-vision.json", "{\"inbounds\":[{\"streamSettings\":{\"realitySettings\":{\"serverNames\":[\"stale.example.test\"],\"maxTimeDiff\":60000,\"privateKey\":\"test\"},\"network\":\"tcp\"}}]}\n")
	f.write(xr+"/nodes/origin.env", "N_TYPE=\"xhttp-cdn\"\nN_ORIGIN=\"tls\"\nN_PORT=\"18444\"\nN_DOMAIN=\"origin.example.test\"\n")
	f.write(xr+"/nodes/external.env", fmt.Sprintf("N_TYPE=\"xhttp-tls\"\nN_PORT=\"18445\"\nN_CERT_SRC=\"%s/fullchain.pem\"\nN_KEY_SRC=\"%s/privkey.pem\"\n", fixture, fixture))
	f.success(f.command(adam, "xray", "repair"))
	base := xr + "/conf.d/00-base.json"
	fwd := xr + "/conf.d/20-forward.json"
	vision = xr + "/conf.d/10-in-vision.json"
	f.success(f.grep("", "-Fq", "\"fwd-f01\"", base))
	f.success(f.grep("", "-Fq", "\"127.0.0.0/8\"", base))
	f.success(f.grep("", "-Fq", "\"fc00::/7\"", base))
	f.reject(f.grep("", "-Fq", "\"::ffff:0:0/96\"", base), "unexpected result for grep -Fq '\"::ffff:0:0/96\"' \"$base\";")
	f.success(f.grep("", "-Fq", "\"address\": \"2001:db8::2\"", fwd))
	f.success(f.grep("", "-Fq", "\"port\": 19001", fwd))
	f.success(f.grep("", "-Fq", "\"network\": \"tcp,udp\"", fwd))
	f.success(f.grep("", "-Fq", "\"followRedirect\": true", fwd))
	f.reject(f.grep("", "-qE", "fwd-(off|bad)", fwd), "unexpected result for grep -qE 'fwd-(off|bad)' \"$fwd\";")
	f.success(f.grep("", "-Fq", "\"current.example.test\"", vision))
	f.success(f.grep("", "-Fq", "\"maxTimeDiff\": 60000", vision))
	equal(f, f.ownerMode(vision), "0:28776:640")
	f.success(f.grep("", "-Fxq", "Environment=\"XRAY_LOCATION_ASSET=/opt/adam-xray\"", "/etc/systemd/system/adam-xray.service"))
	f.success(f.grep("", "-Fxq", "time set-ntp true", os.Getenv("TEST_CALLS")))
	f.success(f.grep("", "-Fxq", "xray run -test -confdir /etc/adam-xray/conf.d", os.Getenv("TEST_CALLS")))
	f.success(f.grep("", "-Fxq", "restart -- adam-xray", os.Getenv("TEST_CALLS")))
	f.success(f.grep("", "-Fxq", "enable -- adam-xray", os.Getenv("TEST_CALLS")))
	equal(f, f.ownerMode(xr+"/certs/origin/privkey.pem"), "0:28776:640")
	f.success(f.grep("", "-Fq", "BEGIN CERTIFICATE", xr+"/certs/origin/fullchain.pem"))
	equal(f, f.hash(fixture+"/fullchain.pem"), f.hash(xr+"/certs/external/fullchain.pem"))
	f.removeAll(xr + "/certs/external/fullchain.pem")
	f.success(f.save(tmp+"/cert-sync", false, f.command(adam, "certs", "sync", "--json")))
	f.success(f.grep("", "-Fq", "\"service\": \"xray:external\"", tmp+"/cert-sync"))
	equal(f, f.hash(fixture+"/fullchain.pem"), f.hash(xr+"/certs/external/fullchain.pem"))
	f.copy(vision, tmp+"/vision")
	f.copy(fwd, tmp+"/forward")
	f.write(xr+"/nodes/vision.env", "N_TYPE=\"vision\"\nN_PORT=\"18443\"\nN_SNI=\"daily.example.test\"\n")
	f.write(xr+"/forward/f01.env", "FWD_ENABLED=\"0\"\n")
	f.write(os.Getenv("TEST_CALLS"), "")
	f.reject(f.commandWith([]string{"XRAY_TEST_REJECT=1"}, "", false, adam, "xray", "repair"), "unexpected result for XRAY_TEST_REJECT=1 \"$ADAM\" xray repair;")
	equal(f, f.hash(tmp+"/vision"), f.hash(vision))
	equal(f, f.hash(tmp+"/forward"), f.hash(fwd))
	f.reject(f.grep("", "-Fxq", "restart -- adam-xray", os.Getenv("TEST_CALLS")), "unexpected result for grep -Fxq 'restart -- adam-xray' \"$TEST_CALLS\";")
	f.reject(f.commandWith([]string{"XRAY_TEST_RESTART=1"}, "", false, adam, "xray", "repair"), "unexpected result for XRAY_TEST_RESTART=1 \"$ADAM\" xray repair;")
	equal(f, f.hash(tmp+"/vision"), f.hash(vision))
	equal(f, f.hash(tmp+"/forward"), f.hash(fwd))
	f.write(os.Getenv("TEST_CALLS"), "")
	f.success(f.command(adam, "maintain"))
	f.success(f.grep("", "-Fq", "\"daily.example.test\"", vision))
	f.success(f.grep("", "-Fxq", "restart -- adam-xray", os.Getenv("TEST_CALLS")))
	f.write(os.Getenv("TEST_CALLS"), "")
	f.success(f.command(adam, "maintain"))
	f.reject(f.grep("", "-Fxq", "restart -- adam-xray", os.Getenv("TEST_CALLS")), "unexpected result for grep -Fxq 'restart -- adam-xray' \"$TEST_CALLS\";")
	for _, tool = range []string{"rc-service", "rc-update"} {
		f.stub(tmp+"/bin/"+tool, "xray-repair-tool-5")
		f.executable(tmp + "/bin/" + tool)
	}
	f.success(f.commandWith([]string{"SVC_INIT_OVERRIDE=openrc"}, "", false, adam, "xray", "repair"))
	f.checkFile(fwd, "-e", false)
	f.success(f.grep("", "-Fxq", "command_user=\"adam-xray:adam-xray\"", "/etc/init.d/adam-xray"))
	f.success(f.grep("", "-Fxq", "rc-service adam-xray restart", os.Getenv("TEST_CALLS")))
	f.success(f.grep("", "-Fxq", "rc-update add adam-xray default", os.Getenv("TEST_CALLS")))
}

func stubXrayRepairXray(f *fixture, program string, args []string) int {
	equal(f, os.Getenv("XRAY_LOCATION_ASSET"), "/opt/adam-xray")
	f.append(os.Getenv("TEST_CALLS"), fmt.Sprintf("xray %s\n", strings.Join(args, " ")))
	equal(f, strings.Join(args, " "), "run -test -confdir /etc/adam-xray/conf.d")
	f.require(os.Getenv("XRAY_TEST_REJECT") != "1", "test \"${XRAY_TEST_REJECT-}\" != 1")
	return 0
}

func stubXrayRepairSystemctl(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_CALLS"), newlineLines(strings.Join(args, " ")))
	f.require(os.Getenv("XRAY_TEST_RESTART")+":"+argument(args, 0) != "1:restart", "test \"${XRAY_TEST_RESTART-}:${1}\" != 1:restart")
	return 0
}

func stubXrayRepairTimedatectl(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_CALLS"), fmt.Sprintf("time %s\n", strings.Join(args, " ")))
	if argument(args, 0) != "show" {
	} else {
		f.success(output("no\n"))
	}
	return 0
}

func stubXrayRepairSs(f *fixture, program string, args []string) int {
	f.success(output(newlineLines("LISTEN 0 50 0.0.0.0:18443 0.0.0.0:*", "LISTEN 0 50 0.0.0.0:18444 0.0.0.0:*", "LISTEN 0 50 0.0.0.0:18445 0.0.0.0:*", "UNCONN 0 0 [::]:19001 [::]:*", "LISTEN 0 50 [::]:19001 [::]:*")))
	return 0
}

func stubXrayRepairTool5(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_CALLS"), fmt.Sprintf("%s %s\n", filepath.Base(program), strings.Join(args, " ")))
	return 0
}

func init() {
	stubHandlers["xray-repair-xray"] = stubXrayRepairXray
	stubHandlers["xray-repair-systemctl"] = stubXrayRepairSystemctl
	stubHandlers["xray-repair-timedatectl"] = stubXrayRepairTimedatectl
	stubHandlers["xray-repair-ss"] = stubXrayRepairSs
	stubHandlers["xray-repair-tool-5"] = stubXrayRepairTool5
}
