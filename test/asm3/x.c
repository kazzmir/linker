extern void foobar(void);
extern int library_value(void);

int main(void) {
    if (library_value() != 42) {
        return 1;
    }
    foobar();
    return 2;
}
