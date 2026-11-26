<?php
namespace Shop\Legacy;

use Illuminate\Support\Facades\DB;

function show($link, $pdo, $wpdb)
{
    $id = $_GET['id'];
    $res = mysqli_query($link, "SELECT * FROM items WHERE id = $id");
    $res = MYSQLI_QUERY($link, 'SELECT * FROM items WHERE id = ' . $id);
    $safe = (int) $_POST['n'];
    $stmt = $pdo->prepare('SELECT * FROM items WHERE id = :id');
    $pdo->query("SELECT * FROM items WHERE name = '" . mysqli_real_escape_string($link, $_GET['name']) . "'");
    $rows = DB::select("SELECT * FROM items WHERE id = $id");
    $rows = DB::select('SELECT * FROM items WHERE id = ?', [$id]);
    $wpdb->get_results("SELECT * FROM wp_posts WHERE ID = " . intval($_GET['p']));
    echo htmlspecialchars($id);
    $fn = $_GET['callback'];
    $fn($id);
}
