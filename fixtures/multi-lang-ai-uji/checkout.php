<?php
// Sample intentionally vulnerable PHP fixture for AiSG Stage 11 tests.
$orderId = $_GET["id"];
$rows = $pdo->query("SELECT * FROM orders WHERE id = " . $_GET["id"]);

$price = $_POST["price"];
$status = $_POST["payment_status"];

$template = file_get_contents($_GET["tpl"]);
echo $template;
