obj-m += memhelper.o
memhelper-y := memhelper_main.o memhelper_resolve.o memhelper_auto.o memhelper_hooks.o plt.o
ccflags-y += -Wno-unused-function
