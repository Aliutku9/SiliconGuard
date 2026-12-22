module fifo_tb;
    reg clk=0, rst_n=1, wr_en=0, rd_en=0;
    reg [15:0] din=0;
    wire [15:0] dout;
    wire empty, full;
    fifo dut(.*);
    integer fd, sample, cycle, i, count;
    reg reset;
    initial begin
        fd = $fopen("input.txt","r");
        if (!$value$plusargs("count=%d",count)) $fatal;
        if ($test$plusargs("trace")) begin
            $dumpfile("trace.vcd");
            $dumpvars(1,fifo_tb);
        end
        for (sample=0; sample<count; sample=sample+1) begin
            // Recreate power-up state between independent samples only.
            rst_n=1;
            dut.rd_ptr=0;
            for (i=0; i<8; i=i+1) dut.mem[i]=0;
            #5 clk=0; rst_n=0;
            #5 clk=1;
            for (cycle=1; cycle<=24; cycle=cycle+1) begin
                #5 clk=0;
                if ($fscanf(fd,"%b %b %b %h\n",reset,wr_en,rd_en,din)!=4) $fatal;
                rst_n=!reset;
                #5 clk=1;
                #1 $display("%0d %0d %b %b %04h",sample,cycle,empty,full,dout);
            end
        end
        $finish(0);
    end
endmodule
