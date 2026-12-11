<?php
// Liste d'attente PseudWho : une inscription par adresse e-mail, sans service tiers.
// Les adresses sont écrites dans _donnees/inscriptions.csv (interdit d'accès web)
// et chaque nouvelle adresse est signalée par e-mail à DESTINATAIRE.
declare(strict_types=1);

const DESTINATAIRE = 'contact@pseudwho.fr';
const EXPEDITEUR   = 'contact@pseudwho.fr'; // doit être une adresse existante du domaine chez OVH
const SITE_HOTE    = 'pseudwho.fr';
const LIMITE_IP    = 5;      // essais par heure et par visiteur
const DELAI_MIN    = 2;      // secondes minimum entre l'affichage de la page et l'envoi
const DOSSIER      = __DIR__ . '/_donnees';

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');

function repondre(int $code, string $etat): void {
    http_response_code($code);
    echo json_encode(['etat' => $etat]);
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') { header('Allow: POST'); repondre(405, 'methode'); }

// Même site uniquement (Origin ou Referer, quand le navigateur les envoie)
$source = $_SERVER['HTTP_ORIGIN'] ?? ($_SERVER['HTTP_REFERER'] ?? '');
if ($source !== '') {
    $h = strtolower((string)parse_url($source, PHP_URL_HOST));
    if ($h !== SITE_HOTE && $h !== 'www.' . SITE_HOTE) { repondre(403, 'origine'); }
}

$brut = file_get_contents('php://input', false, null, 0, 4096);
$d = json_decode((string)$brut, true);
if (!is_array($d)) { repondre(400, 'invalide'); }

// Pièges anti-robots : champ caché rempli, ou envoi trop rapide
$piege = (string)($d['site'] ?? '');
$rendu = (int)($d['t'] ?? 0);              // millisecondes, horloge du navigateur
$ecoule = (time() * 1000 - $rendu) / 1000;
if ($piege !== '') { repondre(200, 'ok'); }      // on fait croire à un succès, rien n'est enregistré
if ($rendu <= 0 || $ecoule < DELAI_MIN) { repondre(429, 'trop_vite'); }

$email = strtolower(trim((string)($d['email'] ?? '')));
if ($email === '' || strlen($email) > 254 || preg_match('/[\r\n,;"\s]/', $email)
    || !filter_var($email, FILTER_VALIDATE_EMAIL)) { repondre(422, 'invalide'); }

if (!is_dir(DOSSIER) && !@mkdir(DOSSIER, 0750)) { repondre(500, 'erreur'); }

// Limite par visiteur : on ne garde qu'une empreinte salée de l'adresse IP
$selFichier = DOSSIER . '/sel.txt';
if (!is_file($selFichier)) { @file_put_contents($selFichier, bin2hex(random_bytes(16))); }
$sel = (string)@file_get_contents($selFichier);
$empreinte = hash('sha256', $sel . ($_SERVER['REMOTE_ADDR'] ?? ''));

$fl = fopen(DOSSIER . '/verrou.lock', 'c');
if (!$fl || !flock($fl, LOCK_EX)) { repondre(500, 'erreur'); }

$maintenant = time();
$fichierLimite = DOSSIER . '/limite.json';
$essais = json_decode((string)@file_get_contents($fichierLimite), true);
if (!is_array($essais)) { $essais = []; }
foreach ($essais as $k => $liste) {         // purge des essais de plus d'une heure
    $essais[$k] = array_values(array_filter((array)$liste, fn($t) => $t > $maintenant - 3600));
    if (!$essais[$k]) { unset($essais[$k]); }
}
$miens = $essais[$empreinte] ?? [];
if (count($miens) >= LIMITE_IP) { flock($fl, LOCK_UN); repondre(429, 'limite'); }
$miens[] = $maintenant;
$essais[$empreinte] = $miens;
@file_put_contents($fichierLimite, json_encode($essais));

// Une seule inscription par adresse
$fichier = DOSSIER . '/inscriptions.csv';
$deja = false;
if (is_file($fichier) && ($f = fopen($fichier, 'r'))) {
    while (($l = fgetcsv($f)) !== false) { if (isset($l[1]) && $l[1] === $email) { $deja = true; break; } }
    fclose($f);
}
$nouveau = false;
if (!$deja) {
    $f = fopen($fichier, 'a');
    if (!$f || fputcsv($f, [date('c'), $email]) === false) { flock($fl, LOCK_UN); repondre(500, 'erreur'); }
    fclose($f);
    $nouveau = true;
}
flock($fl, LOCK_UN);

// Notification : seulement pour une nouvelle adresse. L'échec de l'envoi ne perd rien, l'adresse est déjà enregistrée.
if ($nouveau) {
    $entetes = "From: PseudWho <" . EXPEDITEUR . ">\r\nContent-Type: text/plain; charset=UTF-8";
    @mail(DESTINATAIRE, '=?UTF-8?B?' . base64_encode('Nouvelle inscription PseudWho') . '?=',
          "Nouvelle inscription à la liste d'attente :\r\n" . $email . "\r\n", $entetes);
}

// Même réponse pour une adresse déjà inscrite : on ne révèle pas qui est dans la liste
repondre(200, 'ok');
