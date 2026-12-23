// Образцы для правил cpp.yml: код стенда «Локальный триаж», лицензия MIT. Ошибки сделаны намеренно, файл не собирается и
// не запускается. Перед анализом примеров сборщик (scripts/examples/build.py) выполняет semgrep scan --test: на строке
// после ruleid правило обязано сработать, после ok – обязано промолчать.
#include <iostream>
#include <string>

struct Base {};
struct Derived : Base {};

void cast_pointer(Base *base, void *raw) {
  // ruleid: lt.cpp.unsafe-cast
  Derived *a = static_cast<Derived*>(base);
  // ruleid: lt.cpp.unsafe-cast
  Derived *b = reinterpret_cast<Derived*>(raw);
  // ok: lt.cpp.unsafe-cast
  Derived *c = dynamic_cast<Derived*>(base);
  // ok: lt.cpp.unsafe-cast
  int d = static_cast<int>(3.5);
}

void release_memory() {
  // ruleid: lt.cpp.new-delete-mismatch
  int *a = new int[10];
  delete a;
  // ruleid: lt.cpp.new-delete-mismatch
  Base *b = new Base();
  free(b);
  // ruleid: lt.cpp.new-delete-mismatch
  char *c = (char *)malloc(10);
  delete c;
  // ok: lt.cpp.new-delete-mismatch
  int *d = new int[10];
  delete[] d;
  // ok: lt.cpp.new-delete-mismatch
  Base *e = new Base();
  delete e;
}

void delete_object() {
  // ruleid: lt.cpp.delete-through-base
  Base *a = new Derived();
  delete a;
  // ok: lt.cpp.delete-through-base
  Base *b = new Base();
  delete b;
  // ok: lt.cpp.delete-through-base
  // ruleid: lt.cpp.new-delete-mismatch
  int *c = new int[10];
  delete c;
}

void read_word() {
  // ruleid: lt.cpp.stream-to-buffer
  char word[10];
  std::cin >> word;
  // ok: lt.cpp.stream-to-buffer
  std::string text;
  std::cin >> text;
}

using namespace std;

void read_name() {
  // ruleid: lt.cpp.stream-to-buffer
  char name[10];
  cin >> name;
}
