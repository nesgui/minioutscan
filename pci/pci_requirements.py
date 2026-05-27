# minioutscan/pci/pci_requirements.py
"""Exigences PCI DSS v4.0.1 — libellés et descriptions en français (vue console)."""

from typing import List

PCI_REQUIREMENTS: List[dict] = [
    {
        "id": "1",
        "title": "Mettre en œuvre et maintenir les contrôles de sécurité réseau",
        "description": (
            "Les contrôles de sécurité réseau (pare-feu, segmentation, filtrage) bornent "
            "le trafic entrant et sortant au strict nécessaire."
        ),
        "version": "4.0.1",
        "sub_requirements": [
            {"id": "1.2.1", "title": "Trafic entrant/sortant limité au nécessaire métier"},
            {"id": "1.3.1", "title": "Trafic entrant vers le CDE restreint"},
            {"id": "1.3.2", "title": "Trafic sortant depuis le CDE restreint"},
        ],
    },
    {
        "id": "2",
        "title": "Appliquer des configurations sécurisées à tous les composants",
        "description": (
            "Les réglages par défaut vendeur sont souvent exploités ; ils doivent être durcis "
            "et suivis dans le temps."
        ),
        "version": "4.0.1",
        "sub_requirements": [
            {"id": "2.2.1", "title": "Composants sous logiciels encore supportés par l’éditeur"},
            {"id": "2.2.2", "title": "Comptes par défaut éditeur gérés / sécurisés"},
            {"id": "2.2.5", "title": "Protocoles non sûrs exclus sauf justification documentée"},
        ],
    },
    {
        "id": "3",
        "title": "Protéger les données de compte stockées",
        "description": (
            "Limiter stockage et durée de conservation des données de titulaire réduit l’impact "
            "en cas de fuite."
        ),
        "version": "4.0.1",
        "sub_requirements": [
            {"id": "3.2.1", "title": "Conservation des données limitée au strict nécessaire"},
            {"id": "3.4.1", "title": "PAN rendu illisible partout où il est stocké (chiffrement, hash, troncature)"},
            {"id": "3.5.1", "title": "Numéro de compte primaire (PAN) protégé avec cryptographie robuste"},
        ],
    },
    {
        "id": "4",
        "title": "Protéger les données de titulaire en transit par une cryptographie robuste",
        "description": (
            "Sur les réseaux exposés ou non maîtrisés, les données sensibles doivent être "
            "chiffrées pour limiter interception et falsification."
        ),
        "version": "4.0.1",
        "sub_requirements": [
            {"id": "4.2.1", "title": "Cryptographie forte pour le PAN en transit"},
            {"id": "4.2.1.1", "title": "Inventaire des certificats tenu à jour"},
            {"id": "4.2.1.2", "title": "WLAN transportant du PAN : cryptographie forte"},
        ],
    },
    {
        "id": "5",
        "title": "Protéger les systèmes et réseaux contre les logiciels malveillants",
        "description": (
            "Mail, Web et médias mobiles sont des vecteurs malwares répandus ; prévenir, détecter "
            "et réagir doit être défini."
        ),
        "version": "4.0.1",
        "sub_requirements": [
            {"id": "5.2.1", "title": "Solution anti-malware déployée sur tous les systèmes concernés"},
            {"id": "5.3.3", "title": "Anti-malware mis à jour régulièrement"},
            {"id": "5.3.4", "title": "Journaux d'activité anti-malware activés et protégés"},
        ],
    },
    {
        "id": "6",
        "title": "Développer et maintenir des systèmes et logiciels sûrs",
        "description": (
            "Corriger rapidement les failles connues et intégrer la sécu dans le développement "
            "réduit la surface d’attaque vers les données de cartes."
        ),
        "version": "4.0.1",
        "sub_requirements": [
            {"id": "6.2.4", "title": "Bonnes pratiques d’ingénierie limitant vulnérabilités classiques"},
            {"id": "6.3.3", "title": "Composants protégés contre vulnérabilités connues (patch)"},
            {"id": "6.4.1", "title": "Applications Web exposées : protections contre attaques courantes"},
            {"id": "6.4.2", "title": "Détection automatisée d’attaques contre applications Web"},
        ],
    },
    {
        "id": "7",
        "title": "Restreindre l’accès aux données et systèmes au besoin d’en connaître",
        "description": (
            "Contrôles d’accès fondés sur rôles, moindre privilège et séparation des tâches."
        ),
        "version": "4.0.1",
        "sub_requirements": [
            {"id": "7.2.1", "title": "Modèle de contrôle d’accès défini et appliqué"},
            {"id": "7.2.2", "title": "Droits attribués selon fonction et besoin métier"},
        ],
    },
    {
        "id": "8",
        "title": "Identifier les utilisateurs et authentifier l’accès aux composants système",
        "description": (
            "Identifier de façon fiable qui accède quoi ; authentifier avec des mécanismes adaptés au risque."
        ),
        "version": "4.0.1",
        "sub_requirements": [
            {"id": "8.2.1", "title": "Identifiants uniques par utilisateur"},
            {"id": "8.3.1", "title": "Authentification forte pour les usages concernés"},
            {"id": "8.3.6", "title": "Mots de passe / phrases secrètes : exigences minimales"},
            {"id": "8.6.1", "title": "Comptes applicatifs suivis selon procédures"},
        ],
    },
    {
        "id": "9",
        "title": "Restreindre l’accès physique aux données de titulaire",
        "description": (
            "Site, salle technique et matériel : accès physique = risque vol, copie ou sabotage."
        ),
        "version": "4.0.1",
        "sub_requirements": [],
    },
    {
        "id": "10",
        "title": "Journaliser et surveiller tous les accès système et aux données",
        "description": (
            "Journaux complets et revues régulières pour détection d’abus et recherche incident."
        ),
        "version": "4.0.1",
        "sub_requirements": [
            {"id": "10.2.1", "title": "Journaux d’audit activés et couvrant les événements définis"},
            {"id": "10.3.2", "title": "Journaux protégés contre modification par des individus"},
            {"id": "10.3.3", "title": "Journaux d’audit sauvegardés promptement sur support difficile à altérer"},
            {"id": "10.5.1", "title": "Conservation des journaux minimum 12 mois (3 mois en ligne)"},
        ],
    },
    {
        "id": "11",
        "title": "Tester régulièrement la sécurité des systèmes et des réseaux",
        "description": (
            "Les contrôles (vulnérabilités, configuration, intrusion simulée) vérifient que les défenses "
            "restent efficaces face aux menaces actuelles."
        ),
        "version": "4.0.1",
        "sub_requirements": [
            {"id": "11.2.1", "title": "Détection des points d’accès sans fil non autorisés"},
            {"id": "11.3.1", "title": "Scans de vulnérabilité internes réguliers"},
            {"id": "11.3.2", "title": "Scans de vulnérabilité externes réguliers"},
            {"id": "11.4.1", "title": "Tests d’intrusion périodiques"},
        ],
    },
    {
        "id": "12",
        "title": "Soutenir la sécurité de l’information par politiques et sensibilisation",
        "description": (
            "Direction, RACI et coordination des entités pour une politique de sécurité suivie "
            "et communiquée."
        ),
        "version": "4.0.1",
        "sub_requirements": [],
    },
]
