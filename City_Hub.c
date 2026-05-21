#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <errno.h>

#define MONITOR_PID    ".monitor_pid"
#define MONITOR_BIN    "./monitor_reports"
#define SCORER_BIN     "./scorer"
#define MAX_LINE       512
#define MAX_DISTRICTS  32

//PID-ul procesului hub_mon, pastrat de city_hub pentru cleanup
static pid_t g_hubmon_pid = -1;

//Citire linie completa din fd (terminata cu '\n' sau EOF), apoi returneaza numarul de bytes cititi(0=EOF,-1=eroare)
static int read_line(int fd, char *buf, int maxlen)
{
    int total = 0;
    char c;
    while (total < maxlen - 1)
    {
        int nr = read(fd, &c, 1);
        if (nr <= 0)
        {
            buf[total] = '\0';
            return (nr < 0) ? -1 : total;
        }
        buf[total++] = c;
        if (c == '\n') break;
    }
    buf[total] = '\0';
    return total;
}

//Decodifica prefixul unui mesaj de la monitor si il afiseaza, apoi returneaza 1 daca monitorul s-a oprit(SHUTDOWN/ERROR)
static int display_monitor_line(const char *line)
{
    //Elimina newline de la sfarsit pentru afisare
    char buf[MAX_LINE];
    strncpy(buf, line, sizeof(buf) - 1);
    buf[sizeof(buf)-1] = '\0';
    int len = strlen(buf);
    if (len > 0 && buf[len-1] == '\n') buf[--len] = '\0';

    if (strncmp(buf, "INFO:", 5) == 0)
    {
        printf("[MONITOR] %s\n", buf + 5);
        return 0;
    }
    else if (strncmp(buf, "EVENT:", 6) == 0)
    {
        printf("[MONITOR EVENT] %s\n", buf + 6);
        return 0;
    }
    else if (strncmp(buf, "SHUTDOWN:", 9) == 0)
    {
        printf("[MONITOR] %s\n", buf + 9);
        printf("[HUB] Monitor has shut down.\n");
        return 1;  //monitor s-a oprit
    }
    else if (strncmp(buf, "ERROR:", 6) == 0)
    {
        printf("[MONITOR ERROR] %s\n", buf + 6);
        printf("[HUB] Monitor ended due to error.\n");
        return 1;  //monitor s-a oprit
    }
    else
    {
        //Mesaj fara prefix cunoscut, afiseaza as-is
        printf("[MONITOR] %s\n", buf);
        return 0;
    }
}

//hub_mon e procesul intermediar intre city_hub si monitor_reports, citeste din pipe
static void run_hub_mon(void)
{
    //Creeaza pipe: pipefd[0]=citire, pipefd[1]=scriere
    int pipefd[2];
    if (pipe(pipefd) < 0)
    {
        perror("[HUB_MON] pipe");
        _exit(1);
    }

    //Da fork() la monitor_reports
    pid_t mon_pid = fork();
    if (mon_pid < 0)
    {
        perror("[HUB_MON] fork monitor");
        close(pipefd[0]); close(pipefd[1]);
        _exit(1);
    }

    if (mon_pid == 0)
    {
        //COPIL=monitor_reports, apoi redirecteaza stdout -> capatul de scriere al pipe-ului

        close(pipefd[0]);                  //fara citire
        if (dup2(pipefd[1], STDOUT_FILENO) < 0)
        {
            perror("dup2 monitor stdout");
            _exit(1);
        }
        close(pipefd[1]); //fd original inchis dupa dup2()

        char *args[] = {MONITOR_BIN, NULL};
        execvp(MONITOR_BIN, args);
        perror("execvp monitor_reports");
        _exit(1);
    }

    //PARINTE = hub_mon, apoi citeste din capatul de citire al pipe-ului si afiseaza mesajele
    close(pipefd[1]);

    char line[MAX_LINE];
    int stopped = 0;

    while (!stopped)
    {
        int nr = read_line(pipefd[0], line, sizeof(line));
        if (nr <= 0)
        {
            //EOF pe pipe inseamna ca monitorul a inchis stdout-ul, daca nu am primit SHUTDOWN/ERROR, se anunta tot
            if (!stopped)
                printf("[HUB] Monitor pipe closed (monitor exited).\n");
            break;
        }
        stopped = display_monitor_line(line);
    }

    close(pipefd[0]);

    //Asteapta monitor_reports sa se termine
    int status;
    waitpid(mon_pid, &status, 0);

    _exit(0);   //hub_mon si-a terminat treaba
}

//cmd_start_monitor, apelat din bucla interactiva a city_hub
static void cmd_start_monitor(void)
{
    //Daca hub_mon deja ruleaza, nu se mai porneste iar
    if (g_hubmon_pid > 0)
    {
        //verifica daca mai e viu
        int r = waitpid(g_hubmon_pid, NULL, WNOHANG);
        if (r == 0)
        {
            printf("[HUB] Monitor is already running (hub_mon PID %d).\n",
                   (int)g_hubmon_pid);
            return;
        }
        //A murit deja
        g_hubmon_pid = -1;
    }

    pid_t pid = fork();
    if (pid < 0)
    {
        perror("[HUB] fork hub_mon");
        return;
    }

    if (pid == 0)
    {
        //COPIL=hub_mon
        run_hub_mon();
        //run_hub_mon se termina cu _exit(),deci nu se ajunge aici
    }

    //PARINTE=city_hub, retine PID-ul hub_mon
    g_hubmon_pid = pid;
    printf("[HUB] Monitor started (hub_mon PID %d).\n", (int)pid);
}

//cmd_calculate_scores da fork() cate un scorer per district
static void cmd_calculate_scores(char districts[][128], int n_districts)
{
    if (n_districts == 0)
    {
        printf("[HUB] Usage: calculate_scores <district1> [district2] ...\n");
        return;
    }

    printf("\n[HUB] ══════════ WORKLOAD REPORT ══════════\n");

    for (int d = 0; d < n_districts; d++)
    {
        const char *district = districts[d];

        //Verifica rapid ca directorul exista
        struct stat st;
        if (stat(district, &st) < 0 || !S_ISDIR(st.st_mode))
        {
            printf("[HUB] District '%s': not found, skipping.\n", district);
            continue;
        }

        //Creeaza pipe pentru acest scorer
        int pipefd[2];
        if (pipe(pipefd) < 0)
        {
            perror("[HUB] pipe scorer");
            continue;
        }

        pid_t pid = fork();
        if (pid < 0)
        {
            perror("[HUB] fork scorer");
            close(pipefd[0]); close(pipefd[1]);
            continue;
        }

        if (pid == 0)
        {
            //COPIL=scorer
            close(pipefd[0]);
            if (dup2(pipefd[1], STDOUT_FILENO) < 0)
            {
                perror("dup2 scorer stdout");
                _exit(1);
            }
            close(pipefd[1]);

            char *args[] = {SCORER_BIN, (char *)district, NULL};
            execvp(SCORER_BIN, args);
            perror("execvp scorer");
            _exit(1);
        }

        //PARINTE citeste output-ul scorerului
        close(pipefd[1]);

        char line[MAX_LINE];
        while (1)
        {
            int nr = read_line(pipefd[0], line, sizeof(line));
            if (nr <= 0) break;

            //Elimina newline
            int len = strlen(line);
            if (len > 0 && line[len-1] == '\n') line[--len] = '\0';

            //Decodifica formatul scorer-ului si afiseaza
            if (strncmp(line, "DISTRICT:", 9) == 0)
            {
                printf("\n  District: %s\n", line + 9);
                printf("  %-25s %8s %8s\n", "Inspector", "Score", "Reports");
                printf("  %-25s %8s %8s\n", "─────────────────────────", "───────", "───────");
            }
            else if (strncmp(line, "INSPECTOR:", 10) == 0)
            {
                //Format: INSPECTOR:<name> SCORE:<n> REPORTS:<n>
                char name[64] = {0};
                unsigned int score = 0, reports = 0;
                sscanf(line + 10, "%63s SCORE:%u REPORTS:%u", name, &score, &reports);
                printf("  %-25s %8u %8u\n", name, score, reports);
            }
            else if (strncmp(line, "INFO:", 5) == 0)
            {
                printf("  [info] %s\n", line + 5);
            }
            else if (strncmp(line, "ERROR:", 6) == 0)
            {
                printf("  [error] %s\n", line + 6);
            }
            else if (strncmp(line, "END:", 4) == 0)
            {
                //Linie de terminare – nu o afisam explicit
            }
            else
            {
                printf("  %s\n", line);
            }
        }

        close(pipefd[0]);

        int status;
        waitpid(pid, &status, 0);
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
            printf("  [warning] scorer for '%s' exited with error.\n", district);
    }

    printf("\n[HUB] ══════════════════════════════════════\n\n");
}

//Cleanup la iesire: trimite SIGINT monitorului daca ruleaza
static void cleanup_on_exit(void)
{
    if (g_hubmon_pid > 0)
    {
        //hub_mon da fork() monitor_reports care scrie PID-ul in .monitor_pid, se citesta PID-ul monitorului si se trimite SIGINT.
        int fd = open(MONITOR_PID, O_RDONLY);
        if (fd >= 0)
        {
            char buf[32];
            memset(buf, 0, sizeof(buf));
            read(fd, buf, sizeof(buf) - 1);
            close(fd);
            pid_t mon_pid = (pid_t)atoi(buf);
            if (mon_pid > 0)
            {
                kill(mon_pid, SIGINT);
                printf("[HUB] Sent SIGINT to monitor (PID %d).\n", (int)mon_pid);
            }
        }
        //Asteapta hub_mon sa se termine
        waitpid(g_hubmon_pid, NULL, 0);
        g_hubmon_pid = -1;
    }
}

//Main loop
int main(void)
{
    printf("╔══════════════════════════════════════╗\n");
    printf("║              city_hub                ║\n");
    printf("║  Commands: start_monitor             ║\n");
    printf("║            calculate_scores <d> ...  ║\n");
    printf("║            quit                      ║\n");
    printf("╚══════════════════════════════════════╝\n\n");

    char input[1024];

    while (1)
    {
        //Verifica daca hub_mon s-a terminat singur(non-blocking)
        if (g_hubmon_pid > 0)
        {
            int r = waitpid(g_hubmon_pid, NULL, WNOHANG);
            if (r == g_hubmon_pid)
            {
                printf("[HUB] Monitor process has exited.\n");
                g_hubmon_pid = -1;
            }
        }

        printf("hub> ");
        fflush(stdout);

        if (!fgets(input, sizeof(input), stdin))
        {
            //EOF(Ctrl+D)
            printf("\n");
            break;
        }

        //Elimina newline
        input[strcspn(input, "\n")] = '\0';

        //Ignora linii goale
        if (input[0] == '\0') continue;

        //Parseaza comanda
        if (strcmp(input, "start_monitor") == 0)
        {
            cmd_start_monitor();
        }
        else if (strncmp(input, "calculate_scores", 16) == 0)
        {
            //Extrage lista de districte din restul liniei
            char districts[MAX_DISTRICTS][128];
            int n = 0;

            char *token = strtok(input + 16, " \t");
            while (token && n < MAX_DISTRICTS)
            {
                strncpy(districts[n], token, 127);
                districts[n][127] = '\0';
                n++;
                token = strtok(NULL, " \t");
            }

            cmd_calculate_scores(districts, n);
        }
        else if (strcmp(input, "quit") == 0 || strcmp(input, "exit") == 0)
        {
            printf("[HUB] Shutting down...\n");
            break;
        }
        else
        {
            printf("[HUB] Unknown command: '%s'\n", input);
            printf("[HUB] Commands: start_monitor | calculate_scores <d> ... | quit\n");
        }
    }

    cleanup_on_exit();
    printf("City_Hub closing.\n");
    return 0;
}
