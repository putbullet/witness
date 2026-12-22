# WIT-60 — Vérification des graphiques explicatifs

## Périmètre et corrections

- SHAP local et importance globale : le signe, la direction et la valeur restent lisibles en texte, indépendamment de la couleur des barres. Les tableaux complets gardent leurs en-têtes, légendes et zones de défilement accessibles au clavier.
- Comparaison SHAP/LIME : les sections SHAP et LIME portent le nom de leur méthode pour les lecteurs d'écran. Les titres suivent l'ordre `h3` → `h4` → `h5`. Chaque poids LIME indique explicitement s'il augmente, diminue ou ne modifie pas le substitut local.
- Sur écran étroit, les noms des variables, poids et barres SHAP s'empilent pour éviter les noms coupés lettre par lettre. Les tableaux larges restent dans une zone défilable avec une consigne visible et un focus clavier.
- Les bordures des sélecteurs et boutons secondaires des vues explicatives utilisent une couleur plus perceptible. Les petits libellés du graphique sont légèrement agrandis.

## Vérification

| Contrôle | Résultat |
| --- | --- |
| Tests ciblés des composants SHAP, LIME et comparaison | 25 réussis |
| Suite frontend complète (`npm run test`) | 198 réussis, 22 fichiers |
| `npm run lint` et `npm run build` | Réussis |
| Écran 1440 × 900 | SHAP local, contexte et comparaison SHAP/LIME lisibles ; résultats détaillés toujours présents |
| Écran 375 × 812 | Conditions LIME, directions et graphique SHAP lisibles ; tableau comparatif défilable |
| Écran 320 × 800 | Noms des variables SHAP lisibles après correction ; aucune largeur de page excédentaire (`scrollWidth = clientWidth = 305 px`) |
| Navigation clavier | Zone du tableau SHAP atteinte par Tab inverse ; zone comparative atteinte et défilée avec Flèche droite ; focus visible sur les deux |

Sur fond blanc, les couleurs de texte utilisées ont un contraste calculé de 14,27:1 (`#202d2b`), 6,07:1 (`#566568`), 6,46:1 (`#23695d`) et 6,41:1 (`#a33d35`). La bordure précédente des commandes (`#aebbb7`) avait un contraste de 1,98:1 ; celle utilisée dans les vues explicatives (`#566568`) atteint 6,07:1.

L'importance SHAP globale est couverte par le test du composant et son tableau accessible. Aucune route publique ne l'affiche encore dans cette version ; le contrôle visuel manuel porte donc sur le SHAP local, LIME, leur comparaison et le contexte explicatif.

La validation de la CI, la revue et la fusion de la PR restent à effectuer sur GitHub avant de clore le ticket.
