<?php

namespace VVTS\Types;

require_once(dirname(__FILE__) . "/../autoload.php");

class DnsTransactionMapEntry {
    var $hSocket;
    var $szPeer;
    var $dwExpire;
    var $wClientId; /* transaction id chosen by the client, restored in the answer */

    function __construct($hSocket, $szPeer, $dwExpire, $wClientId) {
        $this->hSocket = $hSocket;
        $this->szPeer = $szPeer;
        $this->dwExpire = $dwExpire;
        $this->wClientId = $wClientId;
    }
}

?>