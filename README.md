# Lab 17 — Cracker OWASP UnCrackable Android Level 3

**Auteur :** DOSSAH Yao Landry  
**Filière :** Génie CyberDefense et Systèmes de Télécommunications Embarquées (GCDSTE)  
**Établissement :** ENSA Marrakech

---

## Contexte pédagogique

Ce laboratoire porte sur l'analyse et le contournement des protections avancées d'une application Android intentionnellement vulnérable : **OWASP UnCrackable Level 3**. L'objectif est de décompiler et patcher l'APK (smali + librairie native), de contourner les mécanismes d'anti-debug, anti-Frida, anti-root et de vérification d'intégrité, puis d'extraire la clé secrète encodée en XOR dans la couche native. L'analyse combine outils statiques (JADX, Ghidra, apktool) et dynamiques, et est réalisée sur un émulateur contrôlé dans un cadre pédagogique autorisé.

---

## Environnement

| Composant | Détail |
|-----------|--------|
| IDE | Android Studio |
| Émulateur | AVD ARM64 (API 30+) |
| Décompilateur Java | JADX-GUI |
| Décompilateur APK | apktool |
| Analyse native | Ghidra |
| Scripting | Python 3 |
| Application cible | UnCrackable-Level3.apk (`sg.vantagepoint.uncrackable3`) |
| Standard de référence | OWASP MASTG |

---

## Architecture du lab

```
UnCrackable-Level3.apk
      │
      ├── MainActivity.java (Java/Dalvik)
      │    ├── verifyLibs()         → vérifie CRC des .so et du DEX via baz()
      │    ├── onCreate()           → anti-root + anti-tamper → showDialog()
      │    └── check.check_code()  → délègue la vérification à la couche native
      │
      └── libfoo.so (native ARM64/x86_64)
           ├── sub_73D0             → anti-debug (ptrace) + anti-Frida (/proc/self/maps)
           ├── FUN_001012c0         → logique obfusquée (LCG + malloc + liste chaînée)
           └── Java_sg_..._check_code → comparaison XOR octet par octet (24 bytes)

Clé encodée  : 1d 08 11 13 0f 17 49 15 0d 00 03 19 5a 1d 13 15 08 0e 5a 00 17 08 13 14
XOR key      : pizzapizzapizzapizzapizz (24 octets)
Mot de passe : making owasp great again
```

---

## Étape 1 — Analyse statique avec JADX-GUI

```bash
# Télécharger l'APK officiel
wget https://github.com/OWASP/owasp-mstg/raw/master/Crackmes/Android/Level_03/UnCrackable-Level3.apk
adb install UnCrackable-Level3.apk
```

Ouvrir l'APK dans JADX-GUI et naviguer vers `sg.vantagepoint.uncrackable3 → MainActivity`.

**Observations :**

| Méthode | Rôle |
|---------|------|
| `verifyLibs()` | Vérifie le CRC des `.so` et du DEX via la fonction native `baz()` — si altéré → `tampered = 31337` |
| `onCreate()` | Appelle `showDialog()` si root détecté ou `tampered ≠ 0` → quitte l'app |
| `System.loadLibrary("foo")` | Charge `libfoo.so` contenant la vraie logique de vérification |
| `check.check_code(string)` | Délègue la vérification du mot de passe à la couche native |

**Conclusion :** La vérification du mot de passe est entièrement native — le code Java ne fait que déclencher le démarrage et les protections.

---

## Étape 2 — Décompiler l'APK avec apktool

```bash
apktool d UnCrackable-Level3.apk -o uncrackable3
```

Structure générée :

```
uncrackable3/
├── smali/sg/vantagepoint/uncrackable3/
│   └── MainActivity.smali
└── lib/
    ├── arm64-v8a/libfoo.so
    └── x86_64/libfoo.so
```

---

## Étape 3 — Patch smali : supprimer le popup « tampered / root »

Ouvrir le fichier :
```
uncrackable3/smali/sg/vantagepoint/uncrackable3/MainActivity.smali
```

Rechercher `showDialog` (Ctrl+F) → aller au **2ème résultat** (dans `onCreate`, vers la ligne 126).

**Bloc original à localiser :**

```smali
invoke-static {}, Lsg/vantagepoint/util/RootDetection;->checkRoot1()Z
move-result v0
if-nez v0, :cond_0
invoke-static {}, Lsg/vantagepoint/util/RootDetection;->checkRoot2()Z
move-result v0
if-nez v0, :cond_0
invoke-static {}, Lsg/vantagepoint/util/RootDetection;->checkRoot3()Z
move-result v0
if-nez v0, :cond_0
...
sget v0, Lsg/vantagepoint/uncrackable3/MainActivity;->tampered:I
if-eqz v0, :cond_1

:cond_0
const-string v0, "Rooting or tampering detected."
invoke-direct {p0, v0}, Lsg/vantagepoint/uncrackable3/MainActivity;->showDialog(Ljava/lang/String;)V
```

**Patch — remplacer les 2 lignes du bloc d'erreur par `return-void` :**

```smali
:cond_0
return-void
.line 130

:cond_1
new-instance v0, Lsg/vantagepoint/uncrackable3/CodeCheck;
```

**Bonus — neutraliser complètement `showDialog` :**

```smali
.method private showDialog(Ljava/lang/String;)V
.locals 3
return-void
.end method
```

Sauvegarder (Ctrl+S).

---

## Étape 4 — Patch de la librairie native avec Ghidra (anti-debug + anti-Frida)

1. Copier `libfoo.so` depuis `uncrackable3/lib/arm64-v8a/` (ou `x86_64/`).
2. Ouvrir Ghidra → New Project → Import File → sélectionner `libfoo.so` → analyser.
3. Dans **Symbol Tree**, chercher `sub_73D0` (fonction dans `.init_array`, exécutée au chargement de la lib).

**Ce que fait `sub_73D0` :**
- Ouvre `/proc/self/maps` et cherche les chaînes `frida` ou `xposed`.
- Utilise `ptrace` pour détecter un débogueur.
- Si détection → appelle `goodbye()` et plante l'app.

**Patch :**
- Double-clic sur `sub_73D0` dans Ghidra.
- Sélectionner la première instruction.
- `Edit → Patch Instruction` → taper `RET`.
- La fonction retourne immédiatement sans exécuter aucune vérification.

**Exporter la lib patchée :** `File → Export → Original File` → remplacer `libfoo.so` dans `uncrackable3/lib/arm64-v8a/`.

**Reconstruction, signature et installation :**

```bash
# Recompiler
apktool b uncrackable3 -o UnCrackable-Level3-patched.apk

# Signer (Linux/macOS)
apksigner sign --ks ~/.android/debug.keystore UnCrackable-Level3-patched.apk

# Signer (Windows)
apksigner sign --ks "%USERPROFILE%\.android\debug.keystore" UnCrackable-Level3-patched.apk
# Mot de passe keystore par défaut : android

# Désinstaller l'ancienne version et installer la patchée
adb uninstall sg.vantagepoint.uncrackable3
adb install -r UnCrackable-Level3-patched.apk
```

**Résultat attendu :** l'app s'ouvre directement sur l'écran « Enter the secret code » sans aucun popup de détection.

---

## Étape 5 — Analyser la logique native de vérification dans libfoo.so

### 5.1 Point d'entrée Java

Dans JADX, `sg.vantagepoint.uncrackable3.MainActivity → verify(View view)` :

```java
String string = ((EditText) findViewById(R.id.edit_text)).getText().toString();
if (this.check.check_code(string)) {
    // Success !
}
```

La décision est déléguée à `check_code()` — fonction JNI native.

### 5.2 Fonction native dans Ghidra

- Chercher `Java_sg_vantagepoint_uncrackable3_Check_check_code` dans Symbol Tree.
- Suivre l'appel vers `FUN_001012c0`.

### 5.3 Structure de la fonction

`FUN_001012c0` contient un bloc répétitif de 90+ itérations — c'est de l'**obfuscation** :

| Élément | Rôle |
|---------|------|
| Calcul LCG (`0x41c64e6d * seed + 0x3039`) | Bruit — compliquer l'analyse statique |
| `malloc(0x10)` répétés | Bruit — construction d'une liste chaînée opaque |
| Écritures finales dans `param_1` | **Données utiles** — la clé encodée |

### 5.4 Constantes extraites (fin de `FUN_001012c0`)

Clé encodée (24 octets, little-endian) :

```
1d 08 11 13 0f 17 49 15  0d 00 03 19 5a 1d 13 15
08 0e 5a 00 17 08 13 14
```

### 5.5 Logique de vérification

La fonction impose `iVar1 == 0x18` (longueur exacte de **24 octets**), puis compare octet par octet :

```
octet_utilisateur[i] == (DAT_00107040[i] XOR local_48[i])
```

C'est une comparaison XOR séquentielle — pas de hashage, pas de chiffrement symétrique.

### 5.6 Décodage de la clé

```python
# decode_key.py
encoded = bytes.fromhex("1d0811130f1749150d0003195a1d1315080e5a0017081314")
xor_key = b"pizzapizzapizzapizzapizzapizza"  # 24 octets utilisés

secret = bytes(a ^ b for a, b in zip(encoded, xor_key))
print("Clé secrète trouvée :", secret.decode())
```

**Résultat :**

```
🔑 Clé secrète trouvée : making owasp great again
```

Saisir cette phrase dans l'application → **« Success! »**

---

## Mapping OWASP MASTG

| Protection | Technique utilisée | Référence MASTG |
|------------|--------------------|----------------|
| Anti-root Java | `RootDetection.checkRoot1/2/3()` | MASTG-TEST-0012 |
| Anti-tamper | CRC des `.so` et DEX via `verifyLibs()` | MASTG-TEST-0038 |
| Anti-debug natif | `ptrace` dans `sub_73D0` | MASTG-TEST-0031 |
| Anti-Frida natif | Scan de `/proc/self/maps` | MASTG-TEST-0031 |
| Obfuscation native | LCG + malloc + liste chaînée (Tigress/O-LLVM) | MASTG-TEST-0034 |
| Vérification secrète | XOR octet par octet (24 bytes) | MASTG-TEST-0036 |

---

## Points clés retenus

- Les protections anti-root/anti-tamper Java sont contournables par patch smali direct (`return-void`) — elles ne sont pas suffisantes seules.
- La détection Frida via `/proc/self/maps` est une technique native courante — un simple `RET` au début de la fonction d'initialisation la neutralise entièrement.
- Dans les fonctions obfusquées, **la fin de la fonction contient les données utiles** — les 90+ `malloc` sont du bruit à ignorer.
- Un XOR octet par octet avec une clé statique (`pizzapizza...`) est un chiffrement trivial à inverser dès que la clé et les données encodées sont extraites de la mémoire.
- Toujours suivre le **flux de données** (le buffer `param_1`) plutôt que lire le pseudo-code linéairement.

---

*Lab réalisé dans le cadre du cours Sécurité des Applications Mobiles — ENSA Marrakech, Filière GCDSTE*
