<?php

namespace VVTS\Classes;

require_once(dirname(__FILE__) . "/../autoload.php");

use \VVTS\Types\TimerEvent;

$g_oMainLoop = null;

class MainLoop {
    var $aObjects;
    var $bExit;
    var $ahUnblockSockets;
    var $aRegisteredTimers;
    var $bTornDown = false;

    static function GetInstance() {
        global $g_oMainLoop;
        if ($g_oMainLoop == null) {
            $g_oMainLoop = new MainLoop();
        }
        return $g_oMainLoop;
    }

    function __construct() {
        global $g_oMainLoop;

        $this->aObjects = [];
        $this->ahUnblockSockets = stream_socket_pair(AF_UNIX, SOCK_STREAM, 0);
        $this->aRegisteredTimers = [];
    }

    function RegisterObject($oUnblockable) {
        array_push($this->aObjects, $oUnblockable);
    }

    function RegisterTimer($oObject, $lpHandler, $lpArgument, $dwMillis) {
        $dwMillis += intval(microtime(1) * 1000) + $dwMillis;
        array_push($this->aRegisteredTimers, new TimerEvent($oObject, $lpHandler, $lpArgument, $dwMillis));
    }

    function CancelTimer($oObject, $lpHandler, $lpArgument) {
        foreach($this->aRegisteredTimers as $i => $oRegisteredTimer) {
            if (
                $oRegisteredTimer->oObject === $oObject &&
                $oRegisteredTimer->lpHandler === $lpHandler &&
                $oRegisteredTimer->lpArgument === $lpArgument
            ) {
                unset($this->aRegisteredTimers[$i]);
                break;
            }
        }
    }

    function GetSoonestTimer() {
        $dwSoonest = null;
        foreach($this->aRegisteredTimers as $oTimer) {
            if ($dwSoonest == null || $oTimer->dwTimestamp < $dwSoonest) {
                $dwSoonest = $oTimer->dwTimestamp;
            }
        }
        if ($dwSoonest != null) {
            $dwSoonest -= intval(microtime(true) * 1000);
        }
        return $dwSoonest < 0 ? 0 : $dwSoonest;
    }

    static function SignalHandler($dwSignal, $aSigInfo) {
        printf("[i] caught signal, interrupting MainLoop\n");
        MainLoop::GetInstance()->bExit = true;
        MainLoop::GetInstance()->Wake();
    }

    function Wake() {
        fwrite($this->ahUnblockSockets[0], "\x00");
    }

    function Loop() {
        pcntl_signal(SIGINT, "\\VVTS\\Classes\\MainLoop::SignalHandler");
        pcntl_signal(SIGTERM, "\\VVTS\\Classes\\MainLoop::SignalHandler");
        pcntl_async_signals(true);

        for(;;) {
            $aRead = [];
            $aWrite = [];
            $aExcept = [];

            array_push($aRead, $this->ahUnblockSockets[1]);
            foreach($this->aObjects as $oObject) {
                $aRead = array_merge($aRead, $oObject->Sockets());
            }

            $dwSoonestTimer = $this->GetSoonestTimer();

            $dwStatus = @stream_select(
                $aRead, $aWrite, $aExcept,
                $dwSoonestTimer === null ? null : intval($dwSoonestTimer / 1000),
                $dwSoonestTimer === null ? null : ($dwSoonestTimer % 1000) * 1000
            );

            // printf("[i] MainLoop unblock\n");
            if ($dwStatus !== false) {
                foreach($this->aObjects as $oObject) {
                    $aSockets = $oObject->Sockets();
                    foreach($aSockets as $hSocket) {
                        if (in_array($hSocket, $aRead, true)) {
                            try {
                                if ($oObject->Onunblock($hSocket) === false) {
                                    // goto _end_error;
                                    $this->bExit = true;
                                }
                            } catch (\Throwable $e) {
                                self::ReportError($e);
                                $this->bExit = true;
                            }
                        }
                    }
                }
            }

            $dwCurrentTime = intval(microtime(true) * 1000);

            foreach($this->aRegisteredTimers as $i => $oRegisteredTimer) {
                if ($oRegisteredTimer->dwTimestamp <= $dwCurrentTime) {
                    unset($this->aRegisteredTimers[$i]);
                    try {
                        if ($oRegisteredTimer->oObject == NULL) {
                            if ($oRegisteredTimer->lpArgument == null) {
                                call_user_func($oRegisteredTimer->lpHandler);
                            } else {
                                call_user_func($oRegisteredTimer->lpHandler, $oRegisteredTimer->lpArgument);
                            }
                        } else {
                            if ($oRegisteredTimer->lpArgument == null) {
                                call_user_func([$oRegisteredTimer->oObject, $oRegisteredTimer->lpHandler]);
                            } else {
                                call_user_func([$oRegisteredTimer->oObject, $oRegisteredTimer->lpHandler], $oRegisteredTimer->lpArgument);
                            }
                        }
                    } catch (\Throwable $e) {
                        self::ReportError($e);
                        $this->bExit = true;
                    }
                }
            }

            if (in_array($this->ahUnblockSockets[1], $aRead, true)) {
                fread($this->ahUnblockSockets[1], 1);
            }

            if ($this->bExit) {
                break;
            }
        }

        // printf("[i] MainLoop exiting\n");
        $this->TeardownAll();
    }

    static function ReportError($e) {
        printf("[-] unhandled %s: %s (%s:%d)\n", get_class($e), $e->getMessage(), $e->getFile(), $e->getLine());
    }

    /*
     * undo everything the registered objects set up (access point interface, helper
     * processes, routes, iptables rules). runs once: after the main loop ends, or from
     * the shutdown handler in vvts.php when php stops because of an error. a failing
     * teardown must not stop the others, so each one is guarded.
     */
    function TeardownAll() {
        if ($this->bTornDown) {
            return;
        }
        $this->bTornDown = true;

        $bClean = true;
        foreach($this->aObjects as $oObject) {
            try {
                $oObject->Teardown();
            } catch (\Throwable $e) {
                printf("[-] error during cleanup of %s: %s\n", get_class($oObject), $e->getMessage());
                $bClean = false;
            }
        }
        RunState::Finish($bClean);
    }
}

?>