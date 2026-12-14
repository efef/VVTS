<?php

namespace VVTS\Classes;

require_once(dirname(__FILE__) . "/../autoload.php");

/*
 * remembers what a VVTS run has set up on this machine (interfaces, client subnets,
 * routes), so the next run can check whether it was all cleaned up. kept under /run,
 * which is emptied on reboot -- just like the state it describes.
 */
class RunState {
    static $aState = null;

    static function GetPath() {
        $szDir = is_dir("/run") ? "/run/vvts" : sys_get_temp_dir() . "/vvts-run";
        return $szDir . "/state.json";
    }

    /* state of the previous run, or null if there is none */
    static function LoadPrevious() {
        $szJson = @file_get_contents(self::GetPath());
        if ($szJson === false) {
            return null;
        }
        $aState = json_decode($szJson, true);
        return is_array($aState) ? $aState : null;
    }

    static function Begin($szTemplate) {
        /*
         * if the previous run didn't clean up (and the test was started anyway with
         * --ignore-leftovers), keep what it set up, so later checks still look for it
         */
        $aPrevious = self::LoadPrevious();
        $bCarryOver = $aPrevious !== null && empty($aPrevious["clean"]);

        self::$aState = [
            "pid" => getmypid(),
            "template" => $szTemplate,
            "started" => date("c"),
            "finished" => null,
            "clean" => false,
            "interfaces" => $bCarryOver ? array_values($aPrevious["interfaces"] ?? []) : [],
            "subnets" => $bCarryOver ? array_values($aPrevious["subnets"] ?? []) : [],
            "routes" => $bCarryOver ? array_values($aPrevious["routes"] ?? []) : []
        ];
        self::Save();
    }

    /* add a value to one of the lists (interfaces, subnets, routes) */
    static function Record($szList, $szValue) {
        if (self::$aState === null || !isset(self::$aState[$szList]) || in_array($szValue, self::$aState[$szList], true)) {
            return;
        }
        self::$aState[$szList][] = $szValue;
        self::Save();
    }

    /* $bClean: whether every teardown step completed without errors */
    static function Finish($bClean) {
        if (self::$aState === null) {
            return;
        }
        self::$aState["finished"] = date("c");
        self::$aState["clean"] = $bClean;
        self::Save();
    }

    static function Save() {
        $szPath = self::GetPath();
        if (!is_dir(dirname($szPath))) {
            @mkdir(dirname($szPath), 0700, true);
        }
        @file_put_contents($szPath, json_encode(self::$aState, JSON_PRETTY_PRINT) . "\n");
    }
}

?>
