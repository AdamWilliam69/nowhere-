package contract

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func contractXrayUpdate(t *testing.T, args []string) {
	f := newFixture(t)
	var bin string
	adam := argument(args, 0)
	fixture := argument(args, 1)
	tmp := t.TempDir()
	f.setenv("ADAM_LANG", "en")
	f.setenv("ADAM_LEGACY_SCRIPT", "/nonexistent")
	f.setenv("SVC_INIT_OVERRIDE", "systemd")
	f.unsetenv("ADAM_ROOT_PREFIX")
	f.unsetenv("GITHUB_TOKEN")
	f.unsetenv("HTTP_PROXY")
	f.unsetenv("NO_PROXY")
	f.unsetenv("no_proxy")
	f.mkdirAll(tmp+"/bin", "/opt/adam-xray", "/etc/adam", "/etc/adam-xray/nodes")
	f.setenv("PATH", tmp+"/bin:"+os.Getenv("PATH"))
	f.setenv("TEST_CALLS", tmp+"/calls")
	proxyPID := f.start(fixture, tmp)
	i := "0"
	for !(fileIs(tmp+"/address", "-s")) {
		f.require(processAlive(proxyPID), "release proxy exited")
		i = strconv.Itoa(number(i) + 1)
		f.require(number(i) < 100, "test \"$i\" -lt 100")
		time.Sleep(100 * time.Millisecond)
	}
	f.setenv("HTTPS_PROXY", "http://"+f.readText(tmp+"/address"))
	f.setenv("SSL_CERT_FILE", tmp+"/ca.pem")
	xr := "/etc/adam-xray"
	bin = "/opt/adam-xray/xray"
	f.stub(bin, "xray-update-bin")
	f.stub(tmp+"/bin/systemctl", "xray-update-systemctl")
	f.stub(tmp+"/bin/ss", "xray-update-ss")
	f.executable(append([]string{bin}, glob(tmp+"/bin/"+"*")...)...)
	f.write("/opt/adam-xray/geoip.dat", "old geo data")
	f.write("/opt/adam-xray/geosite.dat", "retained geosite data")
	f.write(xr+"/nodes/ss.env", "N_TYPE=\"ss2022\"\nN_PORT=\"19444\"\n")
	f.write(xr+"/adam-xray.env", "XRAY_AUTO_UPDATE=\"1\"\nXRAY_CHANNEL=\"stable\"\n")
	f.success(f.command(adam, "maintain"))
	equal(f, f.command(bin, "version").text(), "Xray 26.51.7")
	f.write(xr+"/adam-xray.env", "XRAY_AUTO_UPDATE=\"1\"\nXRAY_CHANNEL=\"prerelease\"\n")
	f.success(f.commandWith([]string{"FAIL_XRAY_VALIDATE=1"}, "", false, adam, "maintain"))
	equal(f, f.command(bin, "version").text(), "Xray 26.51.7")
	f.checkFile(bin+".previous", "-e", false)
	f.success(f.grep("", "-Fq", "Xray configuration validation failed", "/var/log/adam-maintain.log"))
	f.success(f.commandWith([]string{"FAIL_NEW_XRAY=1"}, "", false, adam, "maintain"))
	equal(f, f.command(bin, "version").text(), "Xray 26.51.7")
	equal(f, f.readText("/opt/adam-xray/geoip.dat"), "old geo data")
	f.success(f.grep("", "-Fq", "Xray update: rolled back to the previous binary", "/var/log/adam-maintain.log"))
	equal(f, f.grep("", "-c", "^restart -- adam-xray$", os.Getenv("TEST_CALLS")).text(), "2")
	f.success(f.command(adam, "maintain"))
	equal(f, f.command(bin, "version").text(), "Xray 26.52.2")
	equal(f, f.readText("/opt/adam-xray/geoip.dat"), "new geo data")
	equal(f, f.readText("/opt/adam-xray/geosite.dat"), "retained geosite data")
	equal(f, f.readText("/opt/adam-xray/geoip.dat.previous"), "old geo data")
	f.success(f.grep("", "-Fq", "Xray updated to v26.52.2", "/var/log/adam-maintain.log"))
}

func stubXrayUpdateBin(f *fixture, program string, args []string) int {
	switch subject := argument(args, 0); {
	case subject == "version":
		f.success(output(newlineLines("Xray 26.51.7")))
	case subject == "run":
		equal(f, f.readText("/opt/adam-xray/geoip.dat"), "old geo data")
	}
	return 0
}

func stubXrayUpdateSystemctl(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_CALLS"), newlineLines(strings.Join(args, " ")))
	switch subject := strings.Join(args, " "); {
	case subject == "restart -- adam-xray":
		if (defaultValue(os.Getenv("FAIL_NEW_XRAY"), "0") == "1") && (f.grep(f.command("/opt/adam-xray/xray", "version").stdout, "-Fq", "26.52.2").ok()) {
			return 1
		}
	}
	return 0
}

func stubXrayUpdateSs(f *fixture, program string, args []string) int {
	f.success(output(newlineLines("LISTEN 0 50 0.0.0.0:19444 0.0.0.0:*")))
	return 0
}

func init() {
	stubHandlers["xray-update-bin"] = stubXrayUpdateBin
	stubHandlers["xray-update-systemctl"] = stubXrayUpdateSystemctl
	stubHandlers["xray-update-ss"] = stubXrayUpdateSs
}
