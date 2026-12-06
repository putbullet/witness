# Configuration du backend Witness

## Java et Maven

Le projet conserve Spring Boot 4.2.0, Java 25 et toutes les dépendances du
`pom.xml`. Utiliser le wrapper Maven 3.10.2 fourni, depuis le dossier `backend` :

```powershell
cd D:\Projets\witness\backend
$env:JAVA_HOME = 'C:\Program Files\Java\jdk-25.0.3'
.\mvnw.cmd -v
.\mvnw.cmd -U compile
```

Adapter `JAVA_HOME` au chemin du JDK 25 installé. Cette affectation ne change que
le terminal courant. Maven doit afficher Java 25 et un JDK, pas un simple JRE.

`.mvn/maven.config` charge `.mvn/settings.xml`. Ce fichier utilise Maven Central
pour les dépôts externes des dépendances et des plugins. Toutes les versions
actuelles du projet y sont disponibles. Aucun identifiant GitHub ou Redgate n'est
nécessaire. Les commandes doivent être lancées depuis `backend`, car le chemin
du fichier de paramètres est relatif à ce dossier. Les paramètres Maven globaux
de la machine ne sont pas modifiés ; ce fichier remplace les paramètres
utilisateur pour les commandes de ce projet.

## IntelliJ IDEA

1. Ouvrir `backend/pom.xml` en tant que projet Maven, ou l'ajouter avec
   **Add as Maven Project**, puis **Reload All Maven Projects**.
2. Sélectionner le JDK 25 pour le **Project SDK**, le **JDK for importer** Maven
   et le **JRE** du **Maven Runner**.
3. Sélectionner **Use Maven wrapper** et activer
   **Use settings from .mvn/maven.config**. Si nécessaire, sélectionner
   explicitement `backend/.mvn/settings.xml` comme **User settings file**.
4. Compiler et lancer `BackendApplication` avec le module Maven **backend**.

La configuration locale contenait aussi un module Java `witness` sans
bibliothèques Maven, avec `backend/src/main/java` marqué manuellement comme
racine source. Ces sources appartenaient donc aux deux modules. Ce marquage a
été retiré dans IntelliJ pour laisser le module Maven `backend` gérer ses sources
et ses dépendances. La compilation depuis IntelliJ réussit désormais avec Java
25. Ne pas ajouter les JAR manuellement.

La configuration d'exécution locale `BackendApplication` utilise la classe
`com.witness.backend.BackendApplication`, le classpath du module `backend`, son
JDK 25 et le dossier de travail `backend`.



## Démarrage d’initialisation sans base de données

Prérequis : JDK 25. Le wrapper Maven est fourni dans le projet.

Le profil `init` permet de démarrer le backend sans PostgreSQL.
Dans ce profil, les auto-configurations DataSource, Hibernate JPA
et Flyway sont désactivées. Leurs dépendances restent présentes.

### Compilation et tests

Dans Git Bash, depuis le dossier `backend` :

```bash
./mvnw clean verify
```

Le test `BackendApplicationTests` utilise le profil `init`.

Résultat attendu : `BUILD SUCCESS`.

### Lancement avec Maven

Depuis le dossier `backend` :

```bash
./mvnw spring-boot:run "-Dspring-boot.run.profiles=init"
```

### Lancement avec IntelliJ

Utiliser la configuration `BackendApplication` avec :

- Classe principale : `com.witness.backend.BackendApplication`
- Module : `backend`
- JDK : `25`
- Dossier de travail : `backend`
- Arguments du programme : `--spring.profiles.active=init`

### Vérification de santé

Lorsque l’application est démarrée, ouvrir :

http://localhost:8080/actuator/health

La réponse doit contenir `"status":"UP"`.

Avec le profil `init`, ce contrôle valide le démarrage du backend.
Il ne vérifie pas la connexion à PostgreSQL.

### Intégration PostgreSQL

Lorsque PostgreSQL sera disponible dans Docker, démarrer sans
le profil `init` et renseigner les variables `DB_URL`,
`DB_USERNAME` et `DB_PASSWORD` selon l’environnement fourni
par l’équipe.


## PostgreSQL et démarrage

JPA et Flyway nécessitent une instance PostgreSQL accessible, une base existante
et un utilisateur autorisé. Le backend ne crée pas l'instance ni la base.

| Variable | Valeur par défaut |
| --- | --- |
| `DB_URL` | `jdbc:postgresql://localhost:5432/witness` |
| `DB_USERNAME` | `witness` |
| `DB_PASSWORD` | vide ; à renseigner selon votre instance |

Dans IntelliJ, renseigner ces variables dans la configuration d'exécution.
Dans PowerShell, les définir avant les commandes Maven. Les variables standard
`SPRING_DATASOURCE_URL`, `SPRING_DATASOURCE_USERNAME` et
`SPRING_DATASOURCE_PASSWORD` restent également utilisables.

Une fois la connexion PostgreSQL renseignée :

```powershell
.\mvnw.cmd -U clean verify
.\mvnw.cmd spring-boot:run
```

Depuis un autre terminal :

```powershell
Invoke-RestMethod http://localhost:8080/actuator/health
```

Le statut attendu est `UP`. Le contrôle de santé inclut PostgreSQL. JPA, Flyway
et Spring Security restent actifs ; aucune auto-configuration n'est désactivée.

## Origine des erreurs Maven

Le POM parent de Flyway 12.11.0 déclare notamment les dépôts
`flyway-community-db-support` (GitHub Packages) et `MavenFeed` (Redgate).
Maven 3.10.2 y demande des métadonnées `.meta/prefixes.txt` et reçoit HTTP 401
sans authentification. Le téléchargement complet des plugins peut également
consulter un dépôt Spring milestone hérité. Le miroir Maven Central évite ces
requêtes pour les artefacts publics utilisés par Witness, sans supprimer Flyway
ni remplacer les versions gérées par Spring Boot.

Indépendamment de ces avertissements, l'absence initiale d'URL JDBC empêchait le
démarrage avec `Failed to configure a DataSource`. `application.yml` fournit
désormais une connexion PostgreSQL configurable par l'environnement.

Références : [miroirs Maven](https://maven.apache.org/guides/mini/guide-mirror-settings.html),
[configuration Maven dans IntelliJ](https://www.jetbrains.com/help/idea/maven-support.html),
[compatibilité Java de Spring Boot](https://docs.spring.io/spring-boot/system-requirements.html).
