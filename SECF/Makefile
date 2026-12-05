CC      = gcc
CFLAGS  = -O2 -Wall -Wextra

all: secf

secf: secf.c
	$(CC) $(CFLAGS) secf.c -llz4 -o secf

install: secf
	sudo cp secf /usr/local/bin/secf

clean:
	rm -f secf *.secf *.bin *.img
