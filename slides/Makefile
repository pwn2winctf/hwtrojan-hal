.PHONY: all clean

all: hardware-trojan.pdf

hardware-trojan.pdf: hardware-trojan.tex theme.tex
	latexmk -pdf -interaction=nonstopmode -halt-on-error hardware-trojan.tex

clean:
	latexmk -C hardware-trojan.tex
