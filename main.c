#include <fcntl.h>
#include <gelf.h>
#include <libelf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct {
    Elf_Data* data;
    GElf_Shdr shdr;
} symtab_t;

typedef struct {
    Elf_Data* data;
    GElf_Shdr shdr;
    size_t shdr_index;
} data_t;

void errprint(char* err, int code) {
    fprintf(stderr, "%s\n", err);
    exit(code);
}

void init(int argc, char** argv, int* fd, Elf** e) {
    int i;
    if (argc != 2) {
        errprint("invalid number of args", 20);
    } else if (elf_version(EV_CURRENT) == EV_NONE)
        errprint("ELF library initialization failed", 21);
    else if ((*fd = open(argv[1], O_RDONLY, 0)) < 0)
        errprint("could not open an input file", 22);
    else if ((*e = elf_begin(*fd, ELF_C_READ, NULL)) == NULL)
        errprint("elf_begin() failed", 23);
    else if ((i = gelf_getclass(*e)) != ELFCLASS64)
        errprint("getclass() failed", 24);
}

void close_descriptors(int fd, Elf* e) {
    (void)elf_end(e);
    (void)close(fd);
}

void check_structure(Elf* e,
                     Elf_Data** data_data,
                     Elf_Data** symtab_data,
                     GElf_Shdr* data_shdr,
                     GElf_Shdr* symtab_shdr,
                     size_t* data_shdr_index,
                     size_t* bss_shdr_index) {
    Elf_Scn* scn = NULL;
    GElf_Shdr shdr;
    int bss_found = 0;
    int data_found = 0;
    int symtab_found = 0;
    size_t shstrndx;
    if (elf_getshdrstrndx(e, &shstrndx) != 0) {
        errprint("no section header string table index found", 1);
    }
    size_t section_index = 1;
    while ((scn = elf_nextscn(e, scn)) != NULL) {
        gelf_getshdr(scn, &shdr);

        if (shdr.sh_type == SHT_SYMTAB) {
            *symtab_data = elf_getdata(scn, NULL);
            *symtab_shdr = shdr;
            symtab_found++;
        } else if (strcmp(elf_strptr(e, shstrndx, shdr.sh_name), ".data") ==
                   0) {
            *data_data = elf_getdata(scn, NULL);
            *data_shdr = shdr;
            *data_shdr_index = section_index;
            data_found++;
        } else if (strcmp(elf_strptr(e, shstrndx, shdr.sh_name), ".bss") == 0) {
            *bss_shdr_index = section_index;
            bss_found++;
        }
        section_index++;
    }

    if (bss_found != 1 || data_found != 1 || symtab_found != 1) {
        errprint("invalid number of key sections detected", 2);
    } else if ((*symtab_shdr).sh_entsize == 0) {
        errprint("symtable size is 0", 3);
    } else if (*symtab_data == NULL) {
        errprint(".symtab data is NULL", 4);
    } else if (*data_data == NULL) {
        errprint(".data data is NULL", 5);
    }
}

void search_symtable(Elf* e,
                     Elf_Data* data_data,
                     Elf_Data* symtab_data,
                     GElf_Shdr data_shdr,
                     GElf_Shdr symtab_shdr,
                     size_t data_shdr_index,
                     size_t bss_shdr_index) {
    size_t symtab_entries = symtab_shdr.sh_size / symtab_shdr.sh_entsize;

    for (size_t i = 0; i < symtab_entries; i++) {
        GElf_Sym sym;
        gelf_getsym(symtab_data, i, &sym);

        if (ELF64_ST_TYPE(sym.st_info) == STT_OBJECT &&
            ELF64_ST_BIND(sym.st_info) == STB_GLOBAL &&
            (sym.st_shndx == bss_shdr_index ||
             sym.st_shndx == data_shdr_index) &&
            sym.st_size != 0) {
            int value = 0;

            if (sym.st_shndx == data_shdr_index) {
                unsigned long offset = (unsigned long)sym.st_value -
                                       (unsigned long)data_shdr.sh_addr;
                value = ((int*)data_data->d_buf)[offset / 4];
            }

            printf("Variable name: %s \t Value: %d\n",
                   elf_strptr(e, symtab_shdr.sh_link, sym.st_name), value);
        }
    }
}

void parse_file(Elf* e) {
    Elf_Data* symtab_data = NULL;
    GElf_Shdr symtab_shdr;
    Elf_Data* data_data = NULL;
    GElf_Shdr data_shdr;
    size_t data_shdr_index;
    size_t bss_shdr_index;
    check_structure(e, &data_data, &symtab_data, &data_shdr, &symtab_shdr,
                    &data_shdr_index, &bss_shdr_index);
    search_symtable(e, data_data, symtab_data, data_shdr, symtab_shdr,
                    data_shdr_index, bss_shdr_index);
}

int main(int argc, char** argv) {
    int fd = 0;
    Elf* e = NULL;
    init(argc, argv, &fd, &e);
    parse_file(e);
    close_descriptors(fd, e);
    return 0;
}
