<?php
$mode = getenv('MODE');
if ($mode === 'wiqa') {
    require getenv('LIB') . '/vendor/autoload.php';
    Wiqa\Wiqa::protect(['mode' => 'block', 'stateDir' => getenv('STATE')]);
}
$path = $_SERVER['REQUEST_URI'];
if ($path === '/page') {
    echo 'ok';
    return;
}
$class = $mode === 'wiqa' ? Wiqa\Pdo\Pdo::class : PDO::class;
$db = new $class('mysql:host=127.0.0.1;dbname=shop;charset=utf8mb4', 'shop', 'shop');
$body = json_decode(file_get_contents('php://input'), true);
if ($path === '/attack') {
    echo count($db->query("SELECT * FROM p WHERE name = '" . $body['name'] . "'")->fetchAll());
    return;
}
$out = [];
for ($i = 0; $i < 5; $i++) {
    $ask = $db->prepare('SELECT * FROM p WHERE name = ? OR id = ?');
    $ask->execute([$body['name'], $body['items'][$i % 2]['id']]);
    $out[] = count($ask->fetchAll());
}
header('content-type: application/json');
echo json_encode(['out' => $out]);
