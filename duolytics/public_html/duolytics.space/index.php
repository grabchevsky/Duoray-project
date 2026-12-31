<?php
declare(strict_types=1);
$duoRoles=['duolytics.space'=>'home','lk.duolytics.space'=>'account','st.duolytics.space'=>'collector','collie.duolytics.space'=>'captcha'];
define('DUO_ROLE',$duoRoles[basename(__DIR__)]??'');
require dirname(__DIR__,2).'/duolytics-app.php';
