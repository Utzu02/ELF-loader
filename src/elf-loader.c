// SPDX-License-Identifier: BSD-3-Clause

#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <elf.h>
#include <string.h>
#include <sys/random.h>

#define PAGE_SIZE 0x1000 // 4KB
#define STACK_SIZE 0x100000 // 1MB

void *map_elf(const char *filename)
{
	// This part helps you store the content of the ELF file inside the buffer.
	struct stat st;
	void *file;
	int fd;

	fd = open(filename, O_RDONLY);
	if (fd < 0) {
		perror("open");
		exit(1);
	}

	fstat(fd, &st);

	file = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
	if (file == MAP_FAILED) {
		perror("mmap");
		close(fd);
		exit(1);
	}

	return file;
}

void load_and_run(const char *filename, int argc, char **argv, char **envp)
{

	// Contents of the ELF file are in the buffer: elf_contents[x] is the x-th byte of the ELF file.
	void *elf_contents = map_elf(filename);

	/**
	 * TODO: ELF Header Validation
	 * Validate ELF magic bytes - "Not a valid ELF file" + exit code 3 if invalid.
	 * Validate ELF class is 64-bit (ELFCLASS64) - "Not a 64-bit ELF" + exit code 4 if invalid.
	 */

	Elf64_Ehdr *elf_header = (Elf64_Ehdr *)elf_contents;

	if (elf_header->e_ident[EI_MAG0] != ELFMAG0 ||
	    elf_header->e_ident[EI_MAG1] != ELFMAG1 ||
	    elf_header->e_ident[EI_MAG2] != ELFMAG2 ||
	    elf_header->e_ident[EI_MAG3] != ELFMAG3) {
		fprintf(stderr, "Not a valid ELF file\n");
		exit(3);
	}
	if (elf_header->e_ident[EI_CLASS] != ELFCLASS64) {
		fprintf(stderr, "Not a 64-bit ELF\n");
		exit(4);
	}

	/**
	 * TODO: Load PT_LOAD segments
	 * For minimal syscall-only binaries.
	 * For each PT_LOAD segment:
	 * - Map the segments in memory. Permissions can be RWX for now.
	 */

	Elf64_Phdr *program_headers = (Elf64_Phdr *)((char *)elf_contents + elf_header->e_phoff);
	uintptr_t load_base = 0;

	int is_pie = (elf_header->e_type == ET_DYN);
	int flags = PROT_READ | PROT_WRITE | PROT_EXEC;
	int mmap_flags = MAP_PRIVATE | MAP_ANONYMOUS;
	unsigned long random_offset = 0;

	for (int i = 0; i < elf_header->e_phnum; i++) {
		if (program_headers[i].p_type != PT_LOAD)
			continue;

		Elf64_Addr segment_vaddr = program_headers[i].p_vaddr;
		Elf64_Addr page_start = segment_vaddr & ~(PAGE_SIZE - 1);
		size_t total_size = segment_vaddr + program_headers[i].p_memsz - page_start;

		void *segment_addr;

		if (is_pie && load_base == 0) {
			getrandom(&random_offset, sizeof(random_offset), 0);
			random_offset = (random_offset & 0xFFFFFFFF);
			segment_addr = mmap((void *)random_offset, total_size, flags, mmap_flags, -1, 0);
			load_base = (uintptr_t)segment_addr - page_start;
		} else {
			segment_addr = mmap((void *)(page_start + load_base), total_size,
					    flags, mmap_flags, -1, 0);
		}

		void *data_start = (char *)segment_addr + (segment_vaddr - page_start);

		memcpy(data_start, (char *)elf_contents + program_headers[i].p_offset, program_headers[i].p_filesz);

		if (program_headers[i].p_memsz > program_headers[i].p_filesz) {
			void *bss_start = (char *)data_start + program_headers[i].p_filesz;
			size_t bss_size = program_headers[i].p_memsz - program_headers[i].p_filesz;

			memset(bss_start, 0, bss_size);
		}

		/*
		 * TODO: Load Memory Regions with Correct Permissions
		 * For each PT_LOAD segment:
		 *	- Set memory permissions according to program header p_flags (PF_R, PF_W, PF_X).
		 *	- Use mprotect() or map with the correct permissions directly using mmap().
		 */

		int permissions = 0;

		if (program_headers[i].p_flags & PF_R)
			permissions |= PROT_READ;
		if (program_headers[i].p_flags & PF_W)
			permissions |= PROT_WRITE;
		if (program_headers[i].p_flags & PF_X)
			permissions |= PROT_EXEC;

		mprotect((void *)(page_start + load_base), total_size, permissions);
	}

	// TODO: Setup process stack
	void *stack = mmap(NULL, STACK_SIZE, flags, mmap_flags, -1, 0);
	char *stack_ptr = (char *)stack + STACK_SIZE;
	int envc = 0;

	while (envp[envc] != NULL)
		envc++;

	char *argv_pointers[argc + 1];
	char *envp_pointers[envc + 1];

	for (int i = argc - 1; i >= 0; i--) {
		size_t len = strlen(argv[i]) + 1;

		stack_ptr -= len;
		memcpy(stack_ptr, argv[i], len);
		argv_pointers[i] = stack_ptr;
	}

	for (int i = envc - 1; i >= 0; i--) {
		size_t len = strlen(envp[i]) + 1;

		stack_ptr -= len;
		memcpy(stack_ptr, envp[i], len);
		envp_pointers[i] = stack_ptr;
	}

	stack_ptr -= strlen(filename) + 1;
	memcpy(stack_ptr, filename, strlen(filename) + 1);
	char *execfn_ptr = stack_ptr;

	unsigned char random_bytes[16];

	getrandom(random_bytes, 16, 0);
	stack_ptr -= 16;
	memcpy(stack_ptr, random_bytes, 16);
	char *random_ptr = stack_ptr;

	uint64_t *stack_top = (uint64_t *)stack_ptr;
	uintptr_t phdr_address = 0;

	for (int i = 0; i < elf_header->e_phnum; i++) {
		if (program_headers[i].p_type == PT_PHDR) {
			phdr_address = program_headers[i].p_vaddr + load_base;
			break;
		}
	}

	if (phdr_address == 0) {
		for (int i = 0; i < elf_header->e_phnum; i++) {
			if (program_headers[i].p_type == PT_LOAD &&
			    elf_header->e_phoff >= program_headers[i].p_offset &&
			    elf_header->e_phoff < program_headers[i].p_offset + program_headers[i].p_filesz) {
				uintptr_t offset = elf_header->e_phoff - program_headers[i].p_offset;

				phdr_address = program_headers[i].p_vaddr + load_base + offset;
				break;
			}
		}
	}

	uint64_t auxv[] = {
		AT_PHDR, phdr_address,
		AT_PHENT, elf_header->e_phentsize,
		AT_PHNUM, elf_header->e_phnum,
		AT_PAGESZ, 4096,
		AT_BASE, 0,
		AT_FLAGS, 0,
		AT_ENTRY, elf_header->e_entry + load_base,
		AT_UID, getuid(),
		AT_EUID, geteuid(),
		AT_GID, getgid(),
		AT_EGID, getegid(),
		AT_SECURE, 0,
		AT_RANDOM, (uintptr_t)random_ptr,
		AT_EXECFN, (uintptr_t)execfn_ptr,
		AT_NULL, 0
	};

	int auxv_count = sizeof(auxv) / sizeof(auxv[0]);

	for (int i = auxv_count - 1; i >= 0; i--) {
		stack_top--;
		*stack_top = auxv[i];
	}

	stack_top--;
	*stack_top = 0;
	for (int i = envc - 1; i >= 0; i--) {
		stack_top--;
		*stack_top = (uint64_t)envp_pointers[i];
	}

	stack_top--;
	*stack_top = 0;
	for (int i = argc - 1; i >= 0; i--) {
		stack_top--;
		*stack_top = (uint64_t)argv_pointers[i];
	}

	stack_top--;
	*stack_top = argc;

	// TODO: Set the entry point and the stack pointer
	void (*entry)() = (void (*)())(elf_header->e_entry + load_base);

	// Transfer control
	__asm__ __volatile__(
		"mov %0, %%rsp\n"
		"xor %%rbp, %%rbp\n"
		"jmp *%1\n"
		:
		: "r"(stack_top), "r"(entry)
		: "memory"
	);
}

int main(int argc, char **argv, char **envp)
{
	if (argc < 2) {
		fprintf(stderr, "Usage: %s <static-elf-binary>\n", argv[0]);
		exit(1);
	}

	load_and_run(argv[1], argc - 1, &argv[1], envp);
	return 0;
}
