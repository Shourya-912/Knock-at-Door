// State and City data
    const stateCities = {
      "Andhra Pradesh": ["Amaravati", "Visakhapatnam", "Vijayawada", "Nellore", "Kurnool", "Tirupati", "Anantapur", "Guntur", "Tenali", "Ongole"],
      "Arunachal Pradesh": ["Itanagar", "Naharlagun", "Pasighat", "Tezpur", "Changlang", "Tezu", "Roing", "Seppa", "Ziro", "Namsai"],
      "Assam": ["Guwahati", "Silchar", "Dibrugarh", "Nagaon", "Tinsukia", "Barpeta", "Karimganj", "Sonitpur", "Jorhat", "Golaghat"],
      "Bihar": ["Patna", "Gaya", "Bhagalpur", "Muzaffarpur", "Purnia", "Darbhanga", "Bihar Sharif", "Arrah", "Begusarai", "Katihar"],
      "Chhattisgarh": ["Raipur", "Bhilai", "Durg", "Rajnandgaon", "Bilaspur", "Korba", "Raigarh", "Dhamtari", "Mandir", "Jagdalpur"],
      "Goa": ["Panaji", "Vasco da Gama", "Margao", "Mapusa", "Pernem", "Bicholim", "Ponda", "Sattari", "Sanguem", "Quepem"],
      "Gujarat": ["Ahmedabad", "Surat", "Vadodara", "Rajkot", "Bhavnagar", "Jamnagar", "Junagadh", "Gandhinagar", "Anand", "Nadiad"],
      "Haryana": ["Faridabad", "Gurgaon", "Hisar", "Rohtak", "Panipat", "Ambala", "Yamunanagar", "Karnal", "Jind", "Sirsa"],
      "Himachal Pradesh": ["Shimla", "Solan", "Mandi", "Kangra", "Hamirpur", "Bilaspur", "Kinnaur", "Chamba", "Kullu", "Palampur"],
      "Jharkhand": ["Ranchi", "Dhanbad", "Giridih", "Bokaro", "Hazaribagh", "Dumka", "Deoghar", "Chaibasa", "Medininagar", "Simdega"],
      "Karnataka": ["Bangalore", "Mysore", "Hubli", "Mangalore", "Belgaum", "Gulbarga", "Davangere", "Bellary", "Bijapur", "Shimoga"],
      "Kerala": ["Thiruvananthapuram", "Kochi", "Kozhikode", "Thrissur", "Alappuzha", "Pathanamthitta", "Idukki", "Wayanad", "Kasaragod", "Ernakulam"],
      "Madhya Pradesh": ["Bhopal", "Indore", "Jabalpur", "Gwalior", "Ujjain", "Sagar", "Rewa", "Satna", "Ratlam", "Dewas"],
      "Maharashtra": ["Mumbai", "Pune", "Nagpur", "Thane", "Nashik", "Aurangabad", "Solapur", "Kolhapur", "Amravati", "Nanded"],
      "Manipur": ["Imphal", "Bishnupur", "Thoubal", "Ukhrul", "Senapati", "Churachandpur", "Tamenglong", "Kakching", "Jiribam", "Chandel"],
      "Meghalaya": ["Shillong", "Tura", "Nongstoin", "Jowai", "Baghmara", "Williamnagar", "Nongpoh", "Cherrapunji", "Umroi", "Mairang"],
      "Mizoram": ["Aizawl", "Lunglei", "Saiha", "Champhai", "Lawngtlai", "Mamit", "Kolasib", "Serchhip", "Thenzawl", "Bilkhawthlir"],
      "Nagaland": ["Kohima", "Dimapur", "Mokokchung", "Tuensang", "Kiphire", "Longleng", "Mon", "Phek", "Peren", "Zunheboto"],
      "Odisha": ["Bhubaneswar", "Cuttack", "Rourkela", "Sambalpur", "Balasore", "Puri", "Berhampur", "Jeypore", "Angul", "Dhenkanal"],
      "Punjab": ["Ludhiana", "Amritsar", "Jalandhar", "Patiala", "Bathinda", "Mohali", "Hoshiarpur", "Batala", "Pathankot", "Moga"],
      "Rajasthan": ["Jaipur", "Jodhpur", "Udaipur", "Kota", "Ajmer", "Bikaner", "Alwar", "Bharatpur", "Sikar", "Churu"],
      "Sikkim": ["Gangtok", "Namchi", "Singtam", "Gyalshing", "Mangan", "Pakyong", "Rangpo", "Soreng", "Ravangla", "Dentam"],
      "Tamil Nadu": ["Chennai", "Coimbatore", "Madurai", "Tiruchirappalli", "Salem", "Tirunelveli", "Tiruppur", "Vellore", "Erode", "Thoothukudi"],
      "Telangana": ["Hyderabad", "Warangal", "Nizamabad", "Karimnagar", "Ramagundam", "Khammam", "Mahbubnagar", "Medak", "Nalgonda", "Adilabad"],
      "Tripura": ["Agartala", "Dharmanagar", "Udaipur", "Ambassa", "Kailashahar", "Kumarghat", "Belonia", "Sabroom", "Teliamura", "Jirania"],
      "Uttar Pradesh": ["Lucknow", "Kanpur", "Ghaziabad", "Agra", "Meerut", "Varanasi", "Allahabad", "Moradabad", "Aligarh", "Saharanpur"],
      "Uttarakhand": ["Dehradun", "Haridwar", "Rishikesh", "Nainital", "Almora", "Ranikhet", "Mussoorie", "Auli", "Pithoragarh", "Bageshwar"],
      "West Bengal": ["Kolkata", "Howrah", "Durgapur", "Asansol", "Siliguri", "Maheshtala", "Rajpur Sonarpur", "South Dum Dum", "Rajarhat Gopalpur", "Bhatpara"],
      "Delhi": ["New Delhi", "Delhi", "East Delhi", "North Delhi", "South Delhi", "West Delhi", "Central Delhi", "North-East Delhi", "North-West Delhi", "South-East Delhi"]
    };

    function isValidPhone(phone) {
      const phoneRegex = /^[6-9]\d{9}$/;
      return phoneRegex.test(phone);
    }

    document.addEventListener('DOMContentLoaded', function() {
      const stateSelect = document.querySelector('select[name="state"]');
      const citySelect = document.querySelector('select[name="city"]');
      
      // Populate state dropdown
      for (const state in stateCities) {
        if (!Array.from(stateSelect.options).some(option => option.value === state)) {
          const option = document.createElement('option');
          option.value = state;
          option.textContent = state;
          stateSelect.appendChild(option);
        }
      }
      
      // Populate city dropdown on page load
      const currentState = stateSelect.value;
      if (currentState && stateCities[currentState]) {
        stateCities[currentState].forEach(city => {
          if (!Array.from(citySelect.options).some(option => option.value === city)) {
            const option = document.createElement('option');
            option.value = city;
            option.textContent = city;
            citySelect.appendChild(option);
          }
        });
      }
      
      // Update city dropdown when state changes
      stateSelect.addEventListener('change', function() {
        const selectedState = this.value;
        citySelect.innerHTML = '<option value="">* Select City</option>';
        if (selectedState && stateCities[selectedState]) {
          stateCities[selectedState].forEach(city => {
            const option = document.createElement('option');
            option.value = city;
            option.textContent = city;
            citySelect.appendChild(option);
          });
        }
      });
    });

    // Form submission handler
    document.querySelector('.form-container').addEventListener('submit', function(event) {
      const password = document.querySelector('input[name="password"]').value.trim();
      const confirmPassword = document.querySelector('input[name="confirm_password"]').value.trim();

      // If password is being changed, validate it
      if (password || confirmPassword) {
        if (!password || !confirmPassword) {
          event.preventDefault();
          alert('❌ Please fill both password fields');
          return false;
        }

        if (password.length < 6) {
          event.preventDefault();
          alert('❌ Password must be at least 6 characters long');
          return false;
        }

        if (password !== confirmPassword) {
          event.preventDefault();
          alert('❌ Passwords do not match');
          return false;
        }
      }

      return true;
    });
