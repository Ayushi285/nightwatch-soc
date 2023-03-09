<?php
// Deliberately vulnerable product search (lab only, never deploy). SQL injection via ?q=
$db = new SQLite3('/var/www/data/shop.db');
$q = $_GET['q'] ?? '';
echo "<h1>Acme Shop</h1><form><input name=q value='" . htmlspecialchars($q) . "'><button>Search</button></form>";
if ($q !== '') {
    $res = @$db->query("SELECT name, price FROM products WHERE name LIKE '%$q%'");   // vulnerable on purpose
    while ($res && ($row = $res->fetchArray(SQLITE3_ASSOC))) {
        echo "<p>" . $row['name'] . " : " . $row['price'] . "</p>";                  // reflected, unescaped (XSS)
    }
}
// Path traversal on purpose: ?file=
if (isset($_GET['file'])) { echo "<pre>" . @file_get_contents('/var/www/html/docs/' . $_GET['file']) . "</pre>"; }
