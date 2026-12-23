// Образцы для правил c.yml: код стенда «Локальный триаж», лицензия MIT. Ошибки сделаны намеренно, файл не собирается и
// не запускается. Перед анализом примеров сборщик (scripts/examples/build.py) выполняет semgrep scan --test: на строке
// после ruleid правило обязано сработать, после ok – обязано промолчать.
#include <stdio.h>

void copy_text(char *dst, char *src, wchar_t *wide, wchar_t *name) {
  // ruleid: lt.c.unbounded-copy
  strcpy(dst, src);
  // ruleid: lt.c.unbounded-copy
  strcat(dst, src);
  // ruleid: lt.c.unbounded-copy
  stpcpy(dst, src);
  // ruleid: lt.c.unbounded-copy
  wcscpy(wide, name);
  // ruleid: lt.c.unbounded-copy
  wcscat(wide, name);
  // ok: lt.c.unbounded-copy
  strcpy(dst, "x");
  // ok: lt.c.unbounded-copy
  strcat(dst, "x");
  // ok: lt.c.unbounded-copy
  stpcpy(dst, "x");
  // ok: lt.c.unbounded-copy
  strlcpy(dst, src, 10);
}

void print_to_buffer(char *dst, char *src, char *format, va_list args) {
  // ruleid: lt.c.sprintf
  sprintf(dst, "hi %s", src);
  // ruleid: lt.c.sprintf
  sprintf(dst, "hi %-10s", src);
  // ruleid: lt.c.sprintf
  vsprintf(dst, format, args);
  // ok: lt.c.sprintf
  sprintf(dst, "hi %d", 5);
  // ok: lt.c.sprintf
  snprintf(dst, 10, "hi %s", src);
}

void read_text(char *dst, char *src, FILE *in, int *number) {
  // ruleid: lt.c.gets
  gets(dst);
  // ok: lt.c.gets
  fgets(dst, 10, stdin);
  // ruleid: lt.c.scanf-unbounded
  scanf("%d %s", number, dst);
  // ruleid: lt.c.scanf-unbounded
  fscanf(in, "%s", dst);
  // ruleid: lt.c.scanf-unbounded
  sscanf(src, "%[^,]", dst);
  // ok: lt.c.scanf-unbounded
  scanf("%d %9s", number, dst);
  // ok: lt.c.scanf-unbounded
  sscanf(src, "%d", number);
}

void copy_with_limit(char *dst, char *src) {
  char local[20];
  // ruleid: lt.c.strncpy-no-terminator
  strncpy(dst, src, 5);
  // ok: lt.c.strncpy-no-terminator
  strncpy(local, src, sizeof(local) - 1);
}

void copy_bytes(char *src, int n, int fd, FILE *in) {
  char local[20];
  // ruleid: lt.c.copy-length
  memcpy(local, src, n);
  // ruleid: lt.c.copy-length
  memmove(local, src, n);
  // ruleid: lt.c.copy-length
  fread(local, 1, n, in);
  // ruleid: lt.c.copy-length
  read(fd, local, n);
  // ruleid: lt.c.copy-length
  recv(fd, local, n, 0);
  // ruleid: lt.c.copy-length
  memcpy(local, src, sizeof(local) + n);
  // ok: lt.c.copy-length
  memcpy(local, src, 20);
  // ok: lt.c.copy-length
  memcpy(local, src, sizeof(local));
}

void print_text(char *dst, char *text) {
  // ruleid: lt.c.format-string
  printf(text);
  // ruleid: lt.c.format-string
  fprintf(stderr, text);
  // ruleid: lt.c.format-string
  sprintf(dst, text);
  // ruleid: lt.c.format-string
  snprintf(dst, 20, text);
  // ruleid: lt.c.format-string
  syslog(LOG_INFO, text);
  // ok: lt.c.format-string
  printf("%s", text);
  // ok: lt.c.format-string
  snprintf(dst, 20, "%s", text);
}

void run_command(char *command) {
  // ruleid: lt.c.command-exec
  system(command);
  // ruleid: lt.c.command-exec
  FILE *a = popen(command, "r");
  // ruleid: lt.c.command-exec
  FILE *b = _popen(command, "r");
  // ruleid: lt.c.command-exec
  WinExec(command, 0);
  // ruleid: lt.c.command-exec
  execl("/bin/sh", "sh", "-c", command, NULL);
  // ok: lt.c.command-exec
  system("ls");
  // ok: lt.c.command-exec
  FILE *c = popen("ls", "r");
}

void open_file(char *path, FILE *old) {
  // ruleid: lt.c.path-from-data
  FILE *a = fopen(path, "r");
  // ruleid: lt.c.path-from-data
  int b = open(path, O_RDONLY);
  // ruleid: lt.c.path-from-data
  freopen(path, "r", old);
  // ok: lt.c.path-from-data
  FILE *c = fopen("/etc/app.conf", "r");
  // ok: lt.c.path-from-data
  int d = open("/etc/app.conf", O_RDONLY);
}

void make_temp_file(char *pattern) {
  // ruleid: lt.c.temp-file
  char *a = tmpnam(NULL);
  // ruleid: lt.c.temp-file
  char *b = tempnam(NULL, "app");
  // ruleid: lt.c.temp-file
  char *c = mktemp(pattern);
  // ruleid: lt.c.temp-file
  FILE *d = fopen("/tmp/app", "w");
  // ruleid: lt.c.temp-file
  int e = open("/var/tmp/app", O_WRONLY);
  // ok: lt.c.temp-file
  int f = mkstemp(pattern);
  // ok: lt.c.temp-file
  FILE *g = fopen("/etc/app.conf", "r");
}

void check_then_open(char *path, struct stat *info) {
  // ruleid: lt.c.toctou-access
  if (access(path, R_OK) == 0) { }
  // ruleid: lt.c.toctou-access
  if (_access(path, 4) == 0) { }
  // ruleid: lt.c.toctou-access
  if (stat(path, info) == 0) { }
  // ruleid: lt.c.toctou-access
  if (lstat(path, info) == 0) { }
  // ruleid: lt.c.path-from-data
  FILE *file = fopen(path, "r");
}

void check_only(char *path, struct stat *info) {
  // ok: lt.c.toctou-access
  if (stat(path, info) == 0) { }
}

void copy_to_heap(char *text) {
  // ruleid: lt.c.alloc-no-terminator, lt.c.leak, lt.c.malloc-unchecked
  char *a = malloc(strlen(text));
  // ok: lt.c.alloc-no-terminator
  // ruleid: lt.c.leak, lt.c.malloc-unchecked
  char *b = malloc(strlen(text) + 1);
  // ok: lt.c.alloc-no-terminator
  // ruleid: lt.c.leak, lt.c.malloc-unchecked
  char *c = malloc(1 + strlen(text));
}

void allocate_by_input(int argc, char **argv, char *old) {
  int a = atoi(argv[1]);
  // ruleid: lt.c.alloc-from-input, lt.c.leak, lt.c.malloc-unchecked
  char *p1 = malloc(a);
  long b = atol(argv[1]);
  // ruleid: lt.c.alloc-from-input, lt.c.leak
  char *p2 = calloc(b, 1);
  long c = strtol(argv[1], NULL, 10);
  // ruleid: lt.c.alloc-from-input
  char *p3 = realloc(old, c);
  unsigned long d = strtoul(argv[1], NULL, 10);
  // ruleid: lt.c.alloc-from-input, lt.c.leak, lt.c.malloc-unchecked
  char *p4 = malloc(d);
  unsigned long long e = strtoull(argv[1], NULL, 10);
  // ruleid: lt.c.alloc-from-input, lt.c.leak, lt.c.malloc-unchecked
  char *p5 = malloc(e * 2);
  // ok: lt.c.alloc-from-input
  // ruleid: lt.c.leak, lt.c.malloc-unchecked
  char *p6 = malloc(argc);
}

int pick_by_input(int argc, char **argv) {
  int table[10];
  int a = atoi(argv[1]);
  // ruleid: lt.c.index-from-input
  table[a] = 1;
  long b = atol(argv[1]);
  // ruleid: lt.c.index-from-input
  table[b] = 1;
  long c = strtol(argv[1], NULL, 10);
  // ruleid: lt.c.index-from-input
  table[c] = 1;
  unsigned long d = strtoul(argv[1], NULL, 10);
  // ruleid: lt.c.index-from-input
  int found = table[d];
  if (a >= 0 && a < 10) {
    // ok: lt.c.index-from-input
    table[a] = 2;
  }
  if (a >= 0 && a <= 9) {
    // ok: lt.c.index-from-input
    table[a] = 3;
  }
  // ok: lt.c.index-from-input
  int next = atoi(argv[2]);
  // ok: lt.c.index-from-input
  table[argc] = next;
  return found;
}

void cut_number(int n) {
  // ruleid: lt.c.integer-truncation
  unsigned short a = (unsigned short)n;
  // ruleid: lt.c.integer-truncation
  short b = (short)n;
  // ruleid: lt.c.integer-truncation
  uint16_t c = (uint16_t)n;
  // ok: lt.c.integer-truncation
  long d = (long)n;
}

void free_twice(char *p, char *q) {
  // ruleid: lt.c.double-free, lt.c.free-without-null
  free(p);
  // ruleid: lt.c.free-without-null
  free(p);
  // ok: lt.c.double-free
  free(q);
  q = next_buffer();
  // ruleid: lt.c.free-without-null
  free(q);
}

void free_and_forget(char *p, char *q) {
  // ruleid: lt.c.free-without-null
  free(p);
  // ok: lt.c.free-without-null
  free(q);
  q = NULL;
}

char *lose_memory(char *p1, char *p2, char *p3, char *p4) {
  // ruleid: lt.c.leak, lt.c.malloc-unchecked
  p1 = malloc(10);
  // ruleid: lt.c.leak, lt.c.malloc-unchecked
  p2 = (char *)malloc(10);
  // ruleid: lt.c.leak
  p3 = calloc(10, 1);
  // ruleid: lt.c.leak
  p4 = (char *)calloc(10, 1);
  // ruleid: lt.c.leak, lt.c.malloc-unchecked
  char *a = malloc(10);
  // ruleid: lt.c.leak, lt.c.malloc-unchecked
  char *b = (char *)malloc(10);
  // ruleid: lt.c.leak
  char *c = calloc(10, 1);
  // ruleid: lt.c.leak
  char *d = (char *)calloc(10, 1);
  // ok: lt.c.leak
  // ruleid: lt.c.malloc-unchecked
  char *freed = malloc(10);
  // ruleid: lt.c.free-without-null
  free(freed);
  // ok: lt.c.leak
  // ruleid: lt.c.malloc-unchecked
  char *returned = malloc(10);
  return returned;
}

void allocate(char *p1, char *p2) {
  // ruleid: lt.c.malloc-unchecked, lt.c.leak
  p1 = malloc(10);
  // ruleid: lt.c.malloc-unchecked, lt.c.leak
  p2 = (char *)malloc(10);
  // ruleid: lt.c.malloc-unchecked, lt.c.leak
  char *a = malloc(10);
  // ruleid: lt.c.malloc-unchecked, lt.c.leak
  char *b = (char *)malloc(10);
  // ok: lt.c.malloc-unchecked
  // ruleid: lt.c.leak
  char *checked = malloc(10);
  if (checked == NULL) { return; }
}

void make_session_id(unsigned char *id) {
  // ruleid: lt.c.weak-random
  srand(time(0));
  // ruleid: lt.c.weak-random
  int a = rand();
  // ruleid: lt.c.weak-random
  long b = random();
  // ok: lt.c.weak-random
  getrandom(id, 16, 0);
}

void read_environment(char *value) {
  // ruleid: lt.c.env-decision
  char *home = getenv("HOME");
  // ok: lt.c.env-decision
  setenv("APP_MODE", "safe", 1);
}

void keep_secret(void) {
  // ruleid: lt.c.hardcoded-secret
  char password[] = "sample";
  // ruleid: lt.c.hardcoded-secret
  char admin_pass[10] = "sample";
  // ruleid: lt.c.hardcoded-secret
  const char *api_key = "sample";
  // ok: lt.c.hardcoded-secret
  char *name = "sample";
  // ok: lt.c.hardcoded-secret
  char *token = read_token();
}
