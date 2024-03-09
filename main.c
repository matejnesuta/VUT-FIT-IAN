#include <err.h>
#include <fcntl.h>
#include <gelf.h>
#include <libelf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sysexits.h>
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

// void check_structure(Elf* e,
//                      data_t* data,
//                      symtab_t* symtab,
//                      size_t* bss_shdr_index) {
//     Elf_Scn* s = NULL;
//     GElf_Shdr shdr;
//     int bss_found = 0;
//     int data_found = 0;
//     int symtab_found = 0;
//     size_t index = 0;
//     size_t shstrndx = 0;
//     Elf_Data* data_data = NULL;
//     Elf_Data* symtab_data = NULL;
//     if (elf_getshdrstrndx(e, &shstrndx) != 0) {
//         errprint("no section header string table index found", 1);
//     }
//     do {
//         index++;
//         gelf_getshdr(s, &shdr);
//         if (strcmp(elf_strptr(e, shstrndx, shdr.sh_name), ".bss") == 0) {
//             *bss_shdr_index = index;
//             bss_found++;
//         } else if (strcmp(elf_strptr(e, shstrndx, shdr.sh_name), ".data") ==
//                    0) {
//             data_data = elf_getdata(s, NULL);
//             data->shdr = shdr;
//             data->shdr_index = index;
//             data_found++;
//         } else if (shdr.sh_type == SHT_SYMTAB) {
//             symtab_data = elf_getdata(s, NULL);
//             symtab->shdr = shdr;
//             symtab_found++;
//         }
//     } while ((s = elf_nextscn(e, s)) != NULL);
//     if (bss_found != 1 || data_found != 1 || symtab_found != 1) {
//         errprint("invalid number of key sections detected", 2);
//     } else if (symtab->shdr.sh_entsize == 0) {
//         errprint("symtable size is 0", 3);
//     } else if (symtab_data == NULL) {
//         errprint(".symtab data is NULL", 4);
//     } else if (data_data == NULL) {
//         errprint(".data data is NULL", 5);
//     }
//     data->data = data_data;
//     symtab->data = symtab_data;
// }

// void search_symtable(Elf* e,
//                      data_t data,
//                      symtab_t symtab,
//                      size_t bss_shdr_index) {}

void parse_file(Elf* e) {
    Elf_Scn* scn = NULL;
    GElf_Shdr shdr;
    size_t shstrndx;

    // .symtab section
    Elf_Data* symtab_data = NULL;
    GElf_Shdr symtab_shdr;

    // .data section
    Elf_Data* data_data = NULL;
    GElf_Shdr data_shdr;
    size_t data_shdr_index;
    size_t bss_shdr_index;
    int bss_found = 0;
    int data_found = 0;
    int symtab_found = 0;
    // Get the section header string table index
    if (elf_getshdrstrndx(e, &shstrndx) != 0) {
        errprint("no section header string table index found", 1);
    }

    // Start from the second section because the first section is always NULL
    size_t section_index = 1;
    while ((scn = elf_nextscn(e, scn)) != NULL) {
        gelf_getshdr(scn, &shdr);

        if (shdr.sh_type == SHT_SYMTAB) {
            symtab_data = elf_getdata(scn, NULL);
            symtab_shdr = shdr;
            symtab_found++;
        } else if (strcmp(elf_strptr(e, shstrndx, shdr.sh_name), ".data") ==
                   0) {
            data_data = elf_getdata(scn, NULL);
            data_shdr = shdr;
            data_shdr_index = section_index;
            data_found++;
        } else if (strcmp(elf_strptr(e, shstrndx, shdr.sh_name), ".bss") == 0) {
            bss_shdr_index = section_index;
            bss_found++;
        }

        section_index++;
    }

    if (bss_found != 1 || data_found != 1 || symtab_found != 1) {
        errprint("invalid number of key sections detected", 2);
    } else if (symtab_shdr.sh_entsize == 0) {
        errprint("symtable size is 0", 3);
    } else if (symtab_data == NULL) {
        errprint(".symtab data is NULL", 4);
    } else if (data_data == NULL) {
        errprint(".data data is NULL", 5);
    }

    size_t symtab_entries = symtab_shdr.sh_size / symtab_shdr.sh_entsize;

    // Iterate through the symbol table
    for (size_t i = 0; i < symtab_entries; i++) {
        GElf_Sym sym;
        gelf_getsym(symtab_data, i, &sym);

        // Filter out only global data objects defiend by the user
        if (ELF64_ST_TYPE(sym.st_info) ==
                STT_OBJECT &&  // Symbol is a data object (variable)
            ELF64_ST_BIND(sym.st_info) ==
                STB_GLOBAL &&  // Symbol is globally visible
            (sym.st_shndx == bss_shdr_index ||
             sym.st_shndx == data_shdr_index) &&  // Symbol is in .bss or .data
            sym.st_size != 0  // Symbol has a size, i.e. is allocated
        ) {
            unsigned long value_address = (unsigned long)sym.st_value;
            unsigned long start_address = (unsigned long)data_shdr.sh_addr;
            unsigned long offset = value_address - start_address;

            int value = 0;

            // If the symbol is in .data section, get the value from the .data
            // section If the symbol is in .bss section, the value is 0, so no
            // need to get it
            if (sym.st_shndx == data_shdr_index) {
                value = ((int*)data_data->d_buf)[offset / 4];
            }

            printf("Variable name: %s \t Value: %d\n",
                   elf_strptr(e, symtab_shdr.sh_link, sym.st_name), value);
        }
    }
    // data_t data;
    // symtab_t symtab;
    // size_t bss_shdr_index = 0;
    // // check_structure(e, &data, &symtab, &bss_shdr_index);
    // Elf_Scn* s = NULL;
    // GElf_Shdr shdr;
    // int bss_found = 0;
    // int data_found = 0;
    // int symtab_found = 0;
    // size_t index = 0;
    // size_t shstrndx = 0;
    // Elf_Data* data_data = NULL;
    // Elf_Data* symtab_data = NULL;
    // if (elf_getshdrstrndx(e, &shstrndx) != 0) {
    //     errprint("no section header string table index found", 1);
    // }
    // do {
    //     index++;
    //     gelf_getshdr(s, &shdr);
    //     if (strcmp(elf_strptr(e, shstrndx, shdr.sh_name), ".bss") == 0) {
    //         bss_shdr_index = index;
    //         bss_found++;
    //     } else if (strcmp(elf_strptr(e, shstrndx, shdr.sh_name), ".data") ==
    //                0) {
    //         data_data = elf_getdata(s, NULL);
    //         data.shdr = shdr;
    //         data.shdr_index = index;
    //         data_found++;
    //     } else if (shdr.sh_type == SHT_SYMTAB) {
    //         symtab_data = elf_getdata(s, NULL);
    //         symtab.shdr = shdr;
    //         symtab_found++;
    //     }
    // } while ((s = elf_nextscn(e, s)) != NULL);
    // if (bss_found != 1 || data_found != 1 || symtab_found != 1) {
    //     errprint("invalid number of key sections detected", 2);
    // } else if (symtab.shdr.sh_entsize == 0) {
    //     errprint("symtable size is 0", 3);
    // } else if (symtab_data == NULL) {
    //     errprint(".symtab data is NULL", 4);
    // } else if (data_data == NULL) {
    //     errprint(".data data is NULL", 5);
    // }
    // data.data = data_data;
    // symtab.data = symtab_data;
    // size_t entries = symtab.shdr.sh_size / symtab.shdr.sh_entsize;
    // for (size_t i = 0; i < entries; i++) {
    //     GElf_Sym sym;
    //     gelf_getsym(symtab.data, i, &sym);
    //     // Filter out only global data objects defiend by the user
    //     if (ELF64_ST_TYPE(sym.st_info) ==
    //             STT_OBJECT &&  // Symbol is a data object (variable)
    //         ELF64_ST_BIND(sym.st_info) ==
    //             STB_GLOBAL &&  // Symbol is globally visible
    //         (sym.st_shndx == bss_shdr_index ||
    //          sym.st_shndx == data.shdr_index) &&  // Symbol is in .bss or
    //          .data
    //         sym.st_size != 0  // Symbol has a size, i.e. is allocated
    //     ) {
    //         unsigned long value_address = (unsigned long)sym.st_value;
    //         unsigned long start_address = (unsigned long)data.shdr.sh_addr;

    //         int value = 0;

    //         if (sym.st_shndx == data.shdr_index) {
    //             unsigned long offset = value_address - start_address;
    //             value = ((int*)data_data->d_buf)[offset / sizeof(int)];
    //         }
    //         printf("Variable name: %s \t Value: %d\n",
    //                elf_strptr(e, symtab.shdr.sh_link, sym.st_name), value);
    //     }
    // }
    // search_symtable(e, data, symtab, bss_shdr_index);
}

int main(int argc, char** argv) {
    int fd = 0;
    Elf* e = NULL;
    init(argc, argv, &fd, &e);
    parse_file(e);
    close_descriptors(fd, e);
    return (EX_OK);
}
