<?php
// ============================================
// INTENTIONALLY VULNERABLE PHP CODE FOR TESTING
// DO NOT USE IN PRODUCTION
// ============================================

// ----- SQL Injection (CWE-89) -----
function getUserByName($conn, $username) {
    $query = "SELECT * FROM users WHERE username = '" . $username . "'";
    $result = mysqli_query($conn, $query);
    return mysqli_fetch_assoc($result);
}

function loginUser($conn) {
    $user = $_POST['username'];
    $pass = $_POST['password'];
    $sql = "SELECT * FROM users WHERE username='$user' AND password='$pass'";
    return mysqli_query($conn, $sql);
}

// ----- Cross-Site Scripting / XSS (CWE-79) -----
function displaySearch() {
    $search = $_GET['q'];
    echo "<h1>Search results for: " . $search . "</h1>";
}

function showProfile() {
    $name = $_REQUEST['name'];
    echo "<div class='profile'>Welcome, $name!</div>";
}

// ----- Remote Code Execution / Command Injection (CWE-78) -----
function pingHost() {
    $host = $_GET['host'];
    $output = shell_exec("ping -c 4 " . $host);
    echo "<pre>$output</pre>";
}

function convertImage() {
    $filename = $_POST['file'];
    system("convert " . $filename . " output.png");
}

function runDiag() {
    $cmd = $_GET['cmd'];
    echo exec($cmd);
}

// ----- Local File Inclusion / Path Traversal (CWE-22) -----
function loadPage() {
    $page = $_GET['page'];
    include("/var/www/pages/" . $page);
}

function downloadFile() {
    $file = $_GET['file'];
    $content = file_get_contents($file);
    header('Content-Type: application/octet-stream');
    echo $content;
}

// ----- Server-Side Request Forgery / SSRF (CWE-918) -----
function fetchUrl() {
    $url = $_GET['url'];
    $response = file_get_contents($url);
    echo $response;
}

function proxyRequest() {
    $target = $_POST['target_url'];
    $ch = curl_init($target);
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    $result = curl_exec($ch);
    curl_close($ch);
    echo $result;
}

// ----- Insecure Deserialization (CWE-502) -----
function loadUserSession() {
    $data = $_COOKIE['session_data'];
    $user = unserialize($data);
    return $user;
}

// ----- Hardcoded Credentials (CWE-798) -----
$db_host = "localhost";
$db_user = "admin";
$db_pass = "SuperSecret123!";
$db_name = "production_db";

$api_key = "sk-live-abcdef123456789";

// ----- Weak Cryptography -----
function hashPassword($password) {
    return md5($password);
}

function encryptData($data) {
    $key = "mysecretkey";
    return base64_encode($data);
}
?>
