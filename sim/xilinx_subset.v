`timescale 1ns/1ps

module LUT1 #(parameter [1:0] INIT = 0) (output O, input I0);
  assign O = INIT[I0];
endmodule
module LUT2 #(parameter [3:0] INIT = 0) (output O, input I0, I1);
  assign O = INIT[{I1,I0}];
endmodule
module LUT3 #(parameter [7:0] INIT = 0) (output O, input I0, I1, I2);
  assign O = INIT[{I2,I1,I0}];
endmodule
module LUT4 #(parameter [15:0] INIT = 0) (output O, input I0, I1, I2, I3);
  assign O = INIT[{I3,I2,I1,I0}];
endmodule
module LUT5 #(parameter [31:0] INIT = 0) (output O, input I0, I1, I2, I3, I4);
  assign O = INIT[{I4,I3,I2,I1,I0}];
endmodule
module LUT6 #(parameter [63:0] INIT = 0) (output O, input I0, I1, I2, I3, I4, I5);
  assign O = INIT[{I5,I4,I3,I2,I1,I0}];
endmodule

module FDRE #(parameter INIT = 1'b0) (output reg Q, input C, CE, D, R);
  initial Q = INIT;
  always @(posedge C) if (R) Q <= 1'b0; else if (CE) Q <= D;
endmodule
module FDSE #(parameter INIT = 1'b0) (output reg Q, input C, CE, D, S);
  initial Q = INIT;
  always @(posedge C) if (S) Q <= 1'b1; else if (CE) Q <= D;
endmodule
module FDCE #(parameter INIT = 1'b0) (output reg Q, input C, CE, CLR, D);
  initial Q = INIT;
  always @(posedge C or posedge CLR) if (CLR) Q <= 1'b0; else if (CE) Q <= D;
endmodule
module FDPE #(parameter INIT = 1'b0) (output reg Q, input C, CE, D, PRE);
  initial Q = INIT;
  always @(posedge C or posedge PRE) if (PRE) Q <= 1'b1; else if (CE) Q <= D;
endmodule

module VCC(output P);
  assign P = 1'b1;
endmodule
module GND(output G);
  assign G = 1'b0;
endmodule
