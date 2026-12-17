(() => {
    // Vue.js table component se direct data pakdna
    let table = document.querySelector('.el-table');
    let rawData = [];

    if (table && table.__vue__) {
        rawData = table.__vue__.data || (table.__vue__.store && table.__vue__.store.states.data);
    } else {
        // Alternative method: Har row ki inner state pakdna
        let rows = document.querySelectorAll('.el-table__row');
        rows.forEach(r => {
            if (r.__vue__ && r.__vue__.row) {
                rawData.push(r.__vue__.row);
            }
        });
    }

    if (rawData && rawData.length > 0) {
        console.log("✅ Backend se aya poora raw data mil gaya hai!");
        console.log(rawData); // Complete array print karega
        
        // Data ko Excel/CSV me convert karke download karna
        let csvContent = "\ufeffJMS ID,Name,POS ID,Resident ID\n";
        
        rawData.forEach(item => {
            // Field names system ke hisab se (agar names alag hon to console me dekh sakte hain)
            let jms = item.employeeNo || item.employeeId || item.jmsId || item.code || "";
            let name = item.name || item.employeeName || "";
            let pos = item.posId || item.posNo || item.posCode || item.pos_id || "";
            let resident = item.residentId || item.residentNo || item.idCard || item.resident_id || "";

            csvContent += `"${jms}","${name}","${pos}","${resident}"\n`;
        });

        let blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
        let link = document.createElement("a");
        link.href = URL.URL ? URL.createObjectURL(blob) : window.URL.createObjectURL(blob);
        link.download = "Courier_Backend_Data.csv";
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
        
    } else {
        console.log("⚠️ Raw data table mein nahi mila. Direct API method try karte hain.");
    }
})();