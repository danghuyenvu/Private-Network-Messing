# Compiler and flags
CXX = g++
CC = gcc
CXXFLAGS = -Wall -g -Wextra

# Target executable
TARGETS = ./bin/arpscan #./bin/icmping

all: $(TARGETS)

./bin/arpscan: ./bin/arp.o ./bin/utils.o | ./bin
	$(CXX) $(CXXFLAGS) -o ./bin/arpscan ./bin/arp.o ./bin/utils.o

# ./bin/icmping: ./bin/icmp.o ./bin/utils.o | ./bin
# 	$(CXX) $(CXXFLAGS) -o ./bin/icmping ./bin/icmp.o ./bin/utils.o

./bin/%.o: %.cpp | ./bin
	$(CXX) $(CXXFLAGS) -c $< -o $@

./bin:
	mkdir -p ./bin

# Clean up build files
clean:
	rm -f $(TARGETS) ./bin/*.o