obj-m += memhelper.o
memhelper-y := memhelper_main.o memhelper_resolve.o plt.o
ccflags-y += -Wno-unused-function
