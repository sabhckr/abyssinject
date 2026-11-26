<?php
function find_item($link, $name) {
    return mysqli_query($link, "SELECT * FROM items WHERE name = '" . $name . "'");
}

function find_item_escaped($link, $name) {
    $safe = mysqli_real_escape_string($link, $name);
    return mysqli_query($link, "SELECT * FROM items WHERE name = '" . $safe . "'");
}

function handler($link) {
    find_item($link, $_GET['name']);
    find_item_escaped($link, $_POST['name']);
    $id = $_GET['id'];
    if (!is_numeric($id)) {
        $id = 0;
    }
    mysqli_query($link, "SELECT * FROM items WHERE id = " . $id);
    mysqli_query($link, "SELECT * FROM items WHERE id = " . intval($_GET['page']));
}
