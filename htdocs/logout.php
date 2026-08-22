<?php
require_once __DIR__ . '/lib/auth.php';

start_session();
do_logout();
header('Location: https://login.marktuttle.dev/login.php');
exit;
