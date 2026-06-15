<?php
// Database configuration with hardcoded secret password
$db_pass = "SuperSecretP@ssw0rd123!";
$db_user = "root";

// AWS Integration Keys
define('AWS_KEY', 'AKIAJ4Y3F6G7T8H9K2L5');
define('AWS_SECRET', 'mY+AwSSecr3tK3y/V4lue123456');

function connect() {
    return new PDO('mysql:host=localhost;dbname=test', $db_user, $db_pass);
}
