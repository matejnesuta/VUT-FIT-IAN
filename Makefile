NAME        := ian-proj1
SRCS        := main.c
OBJS        := main.o
CC          :=	gcc	 
CFLAGS      := -Wextra -pedantic -g -std=gnu99 -lelf
RM          := rm -f
MAKEFLAGS   += --no-print-directory

all: $(OBJS) 
	$(CC) $(CFLAGS) -o $(NAME) $^

clean:
	$(RM) $(OBJS)
	$(RM) vgcore.*

fclean: clean
	$(RM) $(NAME)

re:
	$(MAKE) fclean
	$(MAKE) all

.PHONY: clean fclean re all
