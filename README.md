# Project-2
Advanced Stateful Firewall and Network Intrusion Detection Simulator using C

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MAX_RULES 100
#define MAX_FLOWS 500
#define MAX_RATES 100
#define MAX_LOGS 1000

// Firewall rule structure
typedef struct {
    char srcIP[16];
    char dstIP[16];
    char protocol[8];
    int dstPort;
    char action[8];
} FirewallRule;

// Network packet structure
typedef struct {
    char srcIP[16];
    char dstIP[16];
    char protocol[8];
    int srcPort;
    int dstPort;
} Packet;

// Connection tracking structure
typedef struct {
    Packet packet;
    int active;
} Connection;

// Rate monitoring structure
typedef struct {
    char ip[16];
    time_t start;
    int count;
} RateEntry;

// Global variables
FirewallRule rules[MAX_RULES];
Connection connections[MAX_FLOWS];
RateEntry rates[MAX_RATES];

int ruleCount = 0;
int flowCount = 0;
int rateCount = 0;

int allowed = 0;
int blocked = 0;
int suspicious = 0;

// Input functions
void readText(const char *message, char *value, int size) {
    printf("%s", message);
    if (fgets(value, size, stdin) == NULL) {
        value[0] = '\0';
        return;
    }
    value[strcspn(value, "\n")] = '\0';
}

int readNumber(const char *message) {
    char buffer[64];
    char extra;
    int value;

    while (1) {
        readText(message, buffer, sizeof(buffer));

        if (sscanf(buffer, "%d %c", &value, &extra) == 1)
            return value;

        printf("Invalid number. Try again.\n");
    }
}

// IPv4 validation
int validIP(const char *ip) {
    int a, b, c, d;
    char extra;

    if (sscanf(ip, "%d.%d.%d.%d%c",
               &a, &b, &c, &d, &extra) != 4)
        return 0;

    return a >= 0 && a <= 255 &&
           b >= 0 && b <= 255 &&
           c >= 0 && c <= 255 &&
           d >= 0 && d <= 255;
}

// Validate network packet
int validPacket(Packet p) {

    if (!validIP(p.srcIP) || !validIP(p.dstIP))
        return 0;

    if (strcmp(p.protocol, "TCP") == 0 ||
        strcmp(p.protocol, "UDP") == 0) {

        if (p.srcPort < 1 || p.srcPort > 65535 ||
            p.dstPort < 1 || p.dstPort > 65535)
            return 0;

    } else if (strcmp(p.protocol, "ICMP") == 0) {

        if (p.srcPort != 0 || p.dstPort != 0)
            return 0;

    } else {
        return 0;
    }

    return 1;
}

// Check dangerous destination ports
int dangerousPort(int port) {
    return port == 23 ||
           port == 445 ||
           port == 3389 ||
           port == 4444;
}

// Rate-based intrusion detection
int checkRateLimit(char *ip) {

    time_t now = time(NULL);

    for (int i = 0; i < rateCount; i++) {

        if (strcmp(rates[i].ip, ip) == 0) {

            if (now - rates[i].start > 60) {
                rates[i].start = now;
                rates[i].count = 1;
                return 0;
            }

            rates[i].count++;

            return rates[i].count > 10;
        }
    }

    if (rateCount < MAX_RATES) {

        strcpy(rates[rateCount].ip, ip);
        rates[rateCount].start = now;
        rates[rateCount].count = 1;

        rateCount++;
    }

    return 0;
}

// Check existing connection
int connectionExists(Packet p) {

    for (int i = 0; i < flowCount; i++) {

        Packet old = connections[i].packet;

        int sameDirection =
            strcmp(p.srcIP, old.srcIP) == 0 &&
            strcmp(p.dstIP, old.dstIP) == 0 &&
            p.srcPort == old.srcPort &&
            p.dstPort == old.dstPort;

        int reverseDirection =
            strcmp(p.srcIP, old.dstIP) == 0 &&
            strcmp(p.dstIP, old.srcIP) == 0 &&
            p.srcPort == old.dstPort &&
            p.dstPort == old.srcPort;

        if (connections[i].active &&
            strcmp(p.protocol, old.protocol) == 0 &&
            (sameDirection || reverseDirection))
            return 1;
    }

    return 0;
}

// Add connection to tracking table
void addConnection(Packet p) {

    if (flowCount >= MAX_FLOWS)
        return;

    connections[flowCount].packet = p;
    connections[flowCount].active = 1;

    flowCount++;
}

// Add custom firewall rule
void addRule() {

    if (ruleCount >= MAX_RULES) {
        printf("Rule limit reached!\n");
        return;
    }

    FirewallRule r;

    printf("\n--- ADD FIREWALL RULE ---\n");

    readText("Source IP (* for any): ",
             r.srcIP, sizeof(r.srcIP));

    readText("Destination IP (* for any): ",
             r.dstIP, sizeof(r.dstIP));

    readText("Protocol (TCP/UDP/ICMP/ANY): ",
             r.protocol, sizeof(r.protocol));

    readText("Action (ALLOW/DENY): ",
             r.action, sizeof(r.action));

    r.dstPort = readNumber("Destination port (0 for any): ");

    if ((strcmp(r.srcIP, "*") != 0 && !validIP(r.srcIP)) ||
        (strcmp(r.dstIP, "*") != 0 && !validIP(r.dstIP)) ||
        r.dstPort < 0 || r.dstPort > 65535 ||
        (strcmp(r.protocol, "TCP") != 0 &&
         strcmp(r.protocol, "UDP") != 0 &&
         strcmp(r.protocol, "ICMP") != 0 &&
         strcmp(r.protocol, "ANY") != 0) ||
        (strcmp(r.action, "ALLOW") != 0 &&
         strcmp(r.action, "DENY") != 0)) {

        printf("Invalid rule! Rule not added.\n");
        return;
    }

    rules[ruleCount++] = r;

    printf("Firewall rule added successfully!\n");
}

// Display firewall rules
void displayRules() {

    printf("\n--- FIREWALL RULES ---\n");

    if (ruleCount == 0) {
        printf("No custom rules configured.\n");
        return;
    }

    for (int i = 0; i < ruleCount; i++) {

        printf("\nRule %d\n", i + 1);
        printf("Source IP: %s\n", rules[i].srcIP);
        printf("Destination IP: %s\n", rules[i].dstIP);
        printf("Protocol: %s\n", rules[i].protocol);
        printf("Destination Port: %d\n", rules[i].dstPort);
        printf("Action: %s\n", rules[i].action);
    }
}

// Evaluate firewall rules
int evaluateRules(Packet p) {

    // First matching rule wins
    for (int i = 0; i < ruleCount; i++) {

        FirewallRule r = rules[i];

        if ((strcmp(r.srcIP, "*") == 0 ||
             strcmp(r.srcIP, p.srcIP) == 0) &&

            (strcmp(r.dstIP, "*") == 0 ||
             strcmp(r.dstIP, p.dstIP) == 0) &&

            (strcmp(r.protocol, "ANY") == 0 ||
             strcmp(r.protocol, p.protocol) == 0) &&

            (r.dstPort == 0 || r.dstPort == p.dstPort)) {

            return strcmp(r.action, "ALLOW") == 0;
        }
    }

    // Default deny policy
    return 0;
}

// Security event logging
void logEvent(Packet p, const char *action, int score) {

    FILE *file = fopen("firewall.log", "a");

    if (file == NULL) {
        printf("Warning: Could not open log file.\n");
        return;
    }

    time_t now = time(NULL);

    fprintf(file,
        "%s | %s:%d -> %s:%d | %s | %s | Risk Score: %d\n",
        ctime(&now),
        p.srcIP, p.srcPort,
        p.dstIP, p.dstPort,
        p.protocol,
        action,
        score
    );

    fclose(file);
}

// Main packet inspection engine
void inspectPacket() {

    Packet p;
    int score = 0;
    int stateful;

    printf("\n--- PACKET INSPECTION ---\n");

    readText("Source IP: ", p.srcIP, sizeof(p.srcIP));
    readText("Destination IP: ", p.dstIP, sizeof(p.dstIP));

    readText("Protocol (TCP/UDP/ICMP): ",
             p.protocol, sizeof(p.protocol));

    p.srcPort = readNumber("Source Port (0 for ICMP): ");
    p.dstPort = readNumber("Destination Port (0 for ICMP): ");

    if (!validPacket(p)) {

        printf("\n[BLOCKED] Invalid network packet!\n");
        blocked++;
        suspicious++;

        logEvent(p, "BLOCKED_INVALID", 100);
        return;
    }

    // Threat detection
    if (dangerousPort(p.dstPort))
        score += 30;

    if (checkRateLimit(p.srcIP))
        score += 50;

    // Stateful inspection
    stateful = connectionExists(p);

    printf("\n--- SECURITY ANALYSIS ---\n");

    printf("Connection State: %s\n",
           stateful ? "ESTABLISHED" : "NEW");

    printf("Threat Score: %d/100\n", score);

    if (score >= 50) {

        printf("[ALERT] Suspicious traffic detected!\n");

        suspicious++;
        blocked++;

        printf("[BLOCKED] High-risk packet.\n");

        logEvent(p, "BLOCKED_THREAT", score);
        return;
    }

    // Established connections are permitted
    // after threat checks
    if (stateful || evaluateRules(p)) {

        printf("[ALLOWED] Packet passed firewall.\n");

        allowed++;

        if (!stateful)
            addConnection(p);

        logEvent(p, "ALLOWED", score);

    } else {

        printf("[BLOCKED] No matching ALLOW rule.\n");

        blocked++;

        logEvent(p, "BLOCKED_POLICY", score);
    }
}

// View firewall logs
void viewLogs() {

    FILE *file = fopen("firewall.log", "r");
    char line[512];

    printf("\n--- SECURITY EVENT LOGS ---\n");

    if (file == NULL) {
        printf("No log records found.\n");
        return;
    }

    while (fgets(line, sizeof(line), file)) {
        printf("%s", line);
    }

    fclose(file);
}

// Firewall dashboard
void dashboard() {

    printf("\n========== FIREWALL DASHBOARD ==========\n");

    printf("Total Allowed Packets : %d\n", allowed);
    printf("Total Blocked Packets : %d\n", blocked);
    printf("Suspicious Events     : %d\n", suspicious);
    printf("Tracked Connections   : %d\n", flowCount);
    printf("Configured Rules      : %d\n", ruleCount);

    printf("========================================\n");
}

// Main program
int main() {

    int choice;

    printf("\n====================================\n");
    printf(" ADVANCED FIREWALL & IDS SIMULATOR\n");
    printf("====================================\n");

    while (1) {

        printf("\n1. Inspect Network Packet");
        printf("\n2. Add Firewall Rule");
        printf("\n3. View Firewall Rules");
        printf("\n4. View Security Logs");
        printf("\n5. Firewall Dashboard");
        printf("\n6. Exit");

        printf("\n\nEnter Choice: ");

        choice = readNumber("");

        switch (choice) {

            case 1:
                inspectPacket();
                break;

            case 2:
                addRule();
                break;

            case 3:
                displayRules();
                break;

            case 4:
                viewLogs();
                break;

            case 5:
                dashboard();
                break;

            case 6:
                printf("\nFirewall Simulator Terminated.\n");
                return 0;

            default:
                printf("Invalid choice!\n");
        }
    }

    return 0;
}
<img width="884" height="2324" alt="mermaid-diagram" src="https://github.com/user-attachments/assets/5e3a246a-653b-4b33-9072-da0b60a71e03" />
