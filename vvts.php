<?php

require_once dirname(__FILE__) . "/prereq_check.php";
require_once dirname(__FILE__) . "/autoload.php";

use \VVTS\Classes\MainLoop;
use \VVTS\Classes\ScriptParseCtx;
use \VVTS\Classes\ScriptEngine;
use \VVTS\Classes\RunState;
use \VVTS\Classes\LeftoverCheck;
use \VVTS\Types\ScriptDocument;

$bIgnoreLeftovers = false;
$bCheckOnly = false;
$szFile = null;
foreach (array_slice($argv, 1) as $szArg) {
    if ($szArg === "--ignore-leftovers") {
        $bIgnoreLeftovers = true;
    } else if ($szArg === "--check") {
        $bCheckOnly = true;
    } else if ($szFile === null) {
        $szFile = $szArg;
    }
}

if ($szFile === null && !$bCheckOnly) {
    printf("[i] usage: %s [--ignore-leftovers] <state_machine_file>\n", $argv[0]);
    printf("[i]        %s --check   (only check for state left behind by an earlier run)\n", $argv[0]);
    exit(0);
}

/* make sure nothing from an earlier run is still active before starting a new test */
if (!LeftoverCheck::Run()) {
    if ($bCheckOnly || !$bIgnoreLeftovers) {
        printf("[-] not starting%s; clean up first, or pass --ignore-leftovers to run anyway\n", $bCheckOnly ? "" : " the test");
        exit(1);
    }
    printf("[!] --ignore-leftovers given: running anyway, results may be unreliable\n");
} else if ($bCheckOnly) {
    printf("[+] no state left behind by an earlier run\n");
    exit(0);
}

$szScript = @file_get_contents($szFile);
if ($szScript === false) {
    printf("[-] unable to read file " . $szFile);
    exit(-1);
}

$oMainLoop = MainLoop::GetInstance();
RunState::Begin($szFile);

/*
 * last resort: if php stops because of an error the code doesn't catch (or a fatal
 * error such as running out of memory), still remove the access point interface,
 * stop the helper processes and undo routes and iptables rules
 */
register_shutdown_function(function() {
    $aError = error_get_last();
    if ($aError !== null && in_array($aError["type"], [E_ERROR, E_CORE_ERROR, E_COMPILE_ERROR, E_USER_ERROR, E_RECOVERABLE_ERROR], true)) {
        printf("[-] fatal error, cleaning up: %s (%s:%d)\n", $aError["message"], $aError["file"], $aError["line"]);
    }
    MainLoop::GetInstance()->TeardownAll();
});

try {
    $oParseCtx = new ScriptParseCtx($szScript);
    $oParsed = ScriptDocument::Parse($oParseCtx);
    // var_dump($oParsed->ToString());

    $oEngine = ScriptEngine::GetInstance();
    $oEngine->RegisterScript($oParsed);
    $oEngine->EnterInitState();
    $oMainLoop->Loop();
} catch (\Throwable $e) {
    MainLoop::ReportError($e);
    $oMainLoop->TeardownAll();
    exit(1);
}

?>
