<?php

namespace VVTS\Classes;

require_once(dirname(__FILE__) . "/../autoload.php");

/*
 * checks, before a test starts, whether an earlier VVTS run left state behind that
 * would interfere with the new test: its access point interface, helper processes,
 * routes, iptables chains, and connection-tracking (NAT) entries from its clients.
 */
class LeftoverCheck {
    var $aFindings = [];   /* state that makes test results unreliable */
    var $aNotes = [];      /* informational only */
    var $aHints = [];      /* commands that clean up the findings */

    /* returns true when nothing was left behind */
    static function Run() {
        $oCheck = new LeftoverCheck();
        $oCheck->Check(RunState::LoadPrevious());
        $oCheck->Report();
        return count($oCheck->aFindings) === 0;
    }

    function Finding($szText, $szHint = null) {
        $this->aFindings[] = $szText;
        if ($szHint !== null && !in_array($szHint, $this->aHints, true)) {
            $this->aHints[] = $szHint;
        }
    }

    function Check($aPrevious) {
        $aSubnets = [];
        $aRoutes = [];
        $aInterfaces = [];

        /* 1. what the previous run recorded about itself */
        if ($aPrevious !== null) {
            $aSubnets = $aPrevious["subnets"] ?? [];
            $aRoutes = $aPrevious["routes"] ?? [];
            $aInterfaces = $aPrevious["interfaces"] ?? [];
            $dwPid = intval($aPrevious["pid"] ?? 0);

            if ($dwPid > 0 && $dwPid !== getmypid() && self::IsVvtsProcess($dwPid)) {
                $this->Finding(
                    sprintf("another VVTS run is still active (pid %d, %s)", $dwPid, $aPrevious["template"] ?? "?"),
                    sprintf("kill %d", $dwPid)
                );
            } else if (empty($aPrevious["clean"])) {
                $this->Finding(sprintf(
                    "the previous run (%s, started %s) %s",
                    $aPrevious["template"] ?? "?", $aPrevious["started"] ?? "?",
                    ($aPrevious["finished"] ?? null) === null
                        ? "stopped without cleaning up"
                        : "had errors while cleaning up"
                ));
            }
        }

        /* 2. access point and nat64 interfaces */
        $szLinks = (string)shell_exec("ip -o link show 2>/dev/null");
        preg_match_all('/^\d+:\s+([^:@\s]+)/m', $szLinks, $aMatch);
        foreach ($aMatch[1] as $szIf) {
            if (preg_match('/^vvts\d+(_nat64)?$/', $szIf) || in_array($szIf, $aInterfaces, true)) {
                $szAddrs = (string)shell_exec("ip -o addr show dev " . escapeshellarg($szIf) . " 2>/dev/null");
                preg_match_all('/\sinet6?\s+([0-9a-f:.]+\/\d+)/i', $szAddrs, $aAddrMatch);
                $aAddrs = array_values(array_filter($aAddrMatch[1], function($s) { return stripos($s, "fe80:") !== 0; }));
                foreach ($aAddrs as $szAddr) {
                    $aSubnets[] = $szAddr; /* also look for connection tracking entries from this subnet */
                }
                $this->Finding(
                    sprintf("interface %s still exists%s", $szIf, count($aAddrs) ? " (" . implode(", ", $aAddrs) . ")" : ""),
                    substr($szIf, -6) === "_nat64" ? "ip link del " . $szIf : "iw dev " . $szIf . " del"
                );
            }
        }

        /* 3. helper processes started by VVTS */
        foreach (self::FindHelperProcesses() as $dwPid => $szCmdline) {
            $this->Finding(sprintf("helper process still running (pid %d): %s", $dwPid, $szCmdline), "kill " . $dwPid);
        }

        /* 4. routes */
        foreach (array_unique($aRoutes) as $szRoute) {
            $szIp = (strpos($szRoute, ":") !== false) ? "ip -6" : "ip";
            if (trim((string)shell_exec($szIp . " route show " . escapeshellarg($szRoute) . " 2>/dev/null")) !== "") {
                $this->Finding("route " . $szRoute . " added by the previous run still exists", $szIp . " route del " . $szRoute);
            }
        }
        if (trim((string)shell_exec("ip -6 route show 64:ff9b::/96 2>/dev/null")) !== "") {
            $this->Finding("NAT64 route 64:ff9b::/96 still exists", "ip -6 route del 64:ff9b::/96");
        }

        /* 5. iptables chains -- VVTS resets these itself when a test calls miscnet() */
        foreach (["iptables", "ip6tables"] as $szTool) {
            foreach (["nat", "filter"] as $szTable) {
                $szRules = (string)shell_exec($szTool . " -t " . $szTable . " -S 2>/dev/null");
                if (preg_match_all('/^-N (VVTS_\S+)/m', $szRules, $aChainMatch)) {
                    foreach ($aChainMatch[1] as $szChain) {
                        $this->aNotes[] = sprintf("%s chain %s (table %s) still exists; it is reset when the test uses miscnet()", $szTool, $szChain, $szTable);
                    }
                }
            }
        }

        /* 6. connection tracking / NAT entries from the previous test's clients */
        $aSubnets = array_values(array_unique(array_map([self::class, "NormalizeSubnet"], $aSubnets)));
        if (count($aSubnets) > 0) {
            $aEntries = self::ReadConntrack();
            if ($aEntries === null) {
                $this->aNotes[] = "cannot check the connection tracking (NAT) table: install the conntrack package";
            } else {
                $aClients = [];
                $dwCount = 0;
                foreach ($aEntries as $szSrc) {
                    foreach ($aSubnets as $szSubnet) {
                        if (self::InSubnet($szSrc, $szSubnet)) {
                            $dwCount++;
                            $aClients[$szSrc] = true;
                            break;
                        }
                    }
                }
                if ($dwCount > 0) {
                    $this->Finding(
                        sprintf(
                            "%d connection tracking (NAT) entries from the previous test's clients (%s) are still active; " .
                            "their traffic keeps following the previous test's NAT and redirect rules",
                            $dwCount, implode(", ", array_slice(array_keys($aClients), 0, 5)) . (count($aClients) > 5 ? ", ..." : "")
                        ),
                        "conntrack -D -s <client address> (for each address above), or conntrack -F to flush the whole table"
                    );
                }
            }
        }
    }

    function Report() {
        if (count($this->aFindings) === 0) {
            foreach ($this->aNotes as $szNote) {
                printf("[i] %s\n", $szNote);
            }
            return;
        }
        printf("[!] an earlier VVTS run left state behind that can make this test give wrong results:\n");
        foreach ($this->aFindings as $szFinding) {
            printf("      - %s\n", $szFinding);
        }
        foreach ($this->aNotes as $szNote) {
            printf("      - (note) %s\n", $szNote);
        }
        if (count($this->aHints) > 0) {
            printf("[i] to clean up (as root), or reboot:\n");
            foreach ($this->aHints as $szHint) {
                printf("      %s\n", $szHint);
            }
        }
    }

    static function IsVvtsProcess($dwPid) {
        $szCmdline = @file_get_contents("/proc/" . intval($dwPid) . "/cmdline");
        return $szCmdline !== false && strpos($szCmdline, "vvts.php") !== false;
    }

    /* processes whose command line shows that VVTS started them */
    static function FindHelperProcesses() {
        $szBase = realpath(dirname(__FILE__) . "/..");
        $aPatterns = [
            '#^hostapd\s.*/hostapd_\w+$#',
            '#^udhcpd\s.*/udhcpd_\w+$#',
            '#(^|/)external/radvd-[\d.]+/radvd\s#',
            '#(^|/)external/tayga-[\d.]+/tayga\s#',
            '#(^|/)src/(arpresponder|trafficmonitor)\s#',
        ];
        $aFound = [];
        foreach (glob("/proc/[0-9]*/cmdline") as $szFile) {
            $szCmdline = @file_get_contents($szFile);
            if ($szCmdline === false || $szCmdline === "") {
                continue;
            }
            $szCmdline = trim(str_replace("\0", " ", $szCmdline));
            if ($szBase !== false) {
                $szCmdline = str_replace($szBase . "/", "", $szCmdline);
            }
            foreach ($aPatterns as $szPattern) {
                if (preg_match($szPattern, $szCmdline)) {
                    $aFound[intval(basename(dirname($szFile)))] = $szCmdline;
                    break;
                }
            }
        }
        return $aFound;
    }

    /* original source addresses of all tracked connections, or null if the table can't be read */
    static function ReadConntrack() {
        $szTable = null;
        if (trim((string)shell_exec("command -v conntrack 2>/dev/null")) !== "") {
            $szTable = shell_exec("conntrack -L -f ipv4 2>/dev/null; conntrack -L -f ipv6 2>/dev/null");
        } else if (is_readable("/proc/net/nf_conntrack")) {
            $szTable = file_get_contents("/proc/net/nf_conntrack");
        }
        if ($szTable === null || $szTable === false) {
            return null;
        }
        return self::ParseConntrack($szTable);
    }

    /* conntrack -L or /proc/net/nf_conntrack output -> list of original source addresses */
    static function ParseConntrack($szTable) {
        $aSources = [];
        foreach (explode("\n", $szTable) as $szLine) {
            /* the first src= on a line is the original source of the connection */
            if (preg_match('/\bsrc=([0-9a-f:.]+)/i', $szLine, $aMatch)) {
                $aSources[] = $aMatch[1];
            }
        }
        return $aSources;
    }

    static function NormalizeSubnet($szSubnet) {
        if (strpos($szSubnet, "/") === false) {
            $szSubnet .= (strpos($szSubnet, ":") !== false) ? "/128" : "/32";
        }
        return $szSubnet;
    }

    static function InSubnet($szAddr, $szSubnet) {
        list($szNet, $szLen) = explode("/", $szSubnet, 2);
        $abAddr = @inet_pton($szAddr);
        $abNet = @inet_pton($szNet);
        $dwLen = intval($szLen);
        if ($abAddr === false || $abNet === false || strlen($abAddr) !== strlen($abNet) || $dwLen < 0 || $dwLen > strlen($abNet) * 8) {
            return false;
        }
        $dwBytes = $dwLen >> 3;
        if (substr($abAddr, 0, $dwBytes) !== substr($abNet, 0, $dwBytes)) {
            return false;
        }
        if ($dwLen & 7) {
            $bMask = (0xff00 >> ($dwLen & 7)) & 0xff;
            return (ord($abAddr[$dwBytes]) & $bMask) === (ord($abNet[$dwBytes]) & $bMask);
        }
        return true;
    }
}

?>
